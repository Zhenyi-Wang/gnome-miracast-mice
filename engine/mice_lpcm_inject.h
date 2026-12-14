/* WFD LPCM (Miracast v2.3 §4.2.2) MPEG-TS injector for MS-MICE.
 *
 * Patches PMT (adds stream_type=0x83, PID=0x1100, descriptor 83 02 46 3f + CRC32),
 * tracks video PCR, reads 48kHz 2ch S16BE PCM via parec, wraps each 10ms (1920B)
 * frame into PES private_stream_1 (0xBD) + 2 stuffing + WFD header A0 06 00 11,
 * packetizes into PID 0x1100 TS packets, and emits 7-TS-per-RTP (PT=33) datagrams.
 */
#ifndef MICE_LPCM_INJECT_H
#define MICE_LPCM_INJECT_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>

#define WFD_LPCM_PID        0x1100
#define WFD_LPCM_FRAME_BYTES 1920 /* 10ms @ 48kHz * 2ch * 2B */

typedef int (*MiceRtpEmitFn)(void *ctx, const unsigned char *rtp, int len);

typedef struct {
    int enabled;
    int pcm_fd;
    pid_t parec_pid;
    uint16_t pmt_pid;
    int have_pcr;
    uint64_t last_pcr_90k;
    int have_audio_pts;
    uint64_t audio_pts;
    uint8_t audio_cc;

    /* RTP state (synced from incoming video RTP stream) */
    int have_rtp_hdr;
    uint32_t ssrc;
    uint16_t rtp_seq;
    uint32_t rtp_ts;

    /* 7-TS-packet aggregation buffer */
    unsigned char ts_buf[7 * 188];
    int ts_count;

    /* PCM accumulation buffer (1920 bytes = 10ms) */
    unsigned char pcm_buf[WFD_LPCM_FRAME_BYTES];
    int pcm_len;

    uint64_t audio_frames;
} MiceLpcmInjector;

static uint32_t mpegts_crc32(const unsigned char *data, int len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (int i = 0; i < len; i++) {
        crc ^= (uint32_t)data[i] << 24;
        for (int b = 0; b < 8; b++) {
            if (crc & 0x80000000u) crc = (crc << 1) ^ 0x04C11DB7u;
            else crc <<= 1;
        }
    }
    return crc;
}

static void mice_lpcm_close(MiceLpcmInjector *inj) {
    if (inj->pcm_fd >= 0) { close(inj->pcm_fd); inj->pcm_fd = -1; }
    if (inj->parec_pid > 0) {
        kill(inj->parec_pid, SIGTERM);
        int st;
        for (int i = 0; i < 20; i++) {
            if (waitpid(inj->parec_pid, &st, WNOHANG) == inj->parec_pid) break;
            usleep(20000);
        }
        kill(inj->parec_pid, SIGKILL);
        waitpid(inj->parec_pid, &st, WNOHANG);
        inj->parec_pid = -1;
    }
    inj->enabled = 0;
}

static int mice_lpcm_open(MiceLpcmInjector *inj, const char *device) {
    memset(inj, 0, sizeof(*inj));
    inj->pcm_fd = -1;
    inj->parec_pid = -1;

    int pfd[2];
    if (pipe(pfd) != 0) return -1;
    fcntl(pfd[0], F_SETFD, FD_CLOEXEC);
    fcntl(pfd[1], F_SETFD, FD_CLOEXEC);

    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return -1; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        close(pfd[1]);
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, STDERR_FILENO); close(devnull); }
        if (device && device[0]) {
            execlp("parec", "parec", "--raw", "--format=s16be", "--rate=48000",
                   "--channels=2", "--latency-msec=10", "-d", device, (char *)NULL);
        } else {
            execlp("parec", "parec", "--raw", "--format=s16be", "--rate=48000",
                   "--channels=2", "--latency-msec=10", (char *)NULL);
        }
        _exit(127);
    }
    close(pfd[1]);
    int fl = fcntl(pfd[0], F_GETFL, 0);
    if (fl >= 0) fcntl(pfd[0], F_SETFL, fl | O_NONBLOCK);
    inj->pcm_fd = pfd[0];
    inj->parec_pid = pid;
    inj->enabled = 1;
    return 0;
}

static int mice_lpcm_flush_rtp(MiceLpcmInjector *inj, MiceRtpEmitFn emit, void *ctx) {
    if (inj->ts_count <= 0) return 0;
    unsigned char rtp[12 + 7 * 188];
    rtp[0] = 0x80;
    rtp[1] = 33; /* MP2T */
    rtp[2] = (unsigned char)(inj->rtp_seq >> 8);
    rtp[3] = (unsigned char)(inj->rtp_seq & 0xFF);
    inj->rtp_seq++;
    uint32_t ts = inj->have_pcr ? (uint32_t)inj->last_pcr_90k : inj->rtp_ts;
    rtp[4] = (unsigned char)(ts >> 24);
    rtp[5] = (unsigned char)(ts >> 16);
    rtp[6] = (unsigned char)(ts >> 8);
    rtp[7] = (unsigned char)(ts & 0xFF);
    rtp[8]  = (unsigned char)(inj->ssrc >> 24);
    rtp[9]  = (unsigned char)(inj->ssrc >> 16);
    rtp[10] = (unsigned char)(inj->ssrc >> 8);
    rtp[11] = (unsigned char)(inj->ssrc & 0xFF);
    int payload_len = inj->ts_count * 188;
    memcpy(rtp + 12, inj->ts_buf, (size_t)payload_len);
    inj->ts_count = 0;
    return emit(ctx, rtp, 12 + payload_len);
}

static int mice_lpcm_push_ts(MiceLpcmInjector *inj, const unsigned char pkt[188],
                             MiceRtpEmitFn emit, void *ctx) {
    memcpy(inj->ts_buf + inj->ts_count * 188, pkt, 188);
    inj->ts_count++;
    if (inj->ts_count == 7) {
        return mice_lpcm_flush_rtp(inj, emit, ctx);
    }
    return 0;
}

/* Patch PMT TS packet in-place to declare WFD LPCM stream (0x83, PID 0x1100, desc 83 02 46 3f) */
static void mice_lpcm_patch_pmt(unsigned char pkt[188]) {
    int pusi = (pkt[1] >> 6) & 1;
    int afc = (pkt[3] >> 4) & 3;
    if (!pusi || !(afc & 1)) return;
    int off = 4;
    if (afc & 2) off += 1 + pkt[4];
    if (off >= 180) return;
    int ptr = pkt[off];
    off += 1 + ptr;
    if (off + 12 >= 188 || pkt[off] != 0x02) return; /* table_id 0x02 = PMT */

    int sec_len = ((pkt[off + 1] & 0x0F) << 8) | pkt[off + 2];
    int sec_end = off + 3 + sec_len; /* includes 4-byte CRC32 */
    if (sec_end > 188 || sec_len < 13) return;

    /* Check if PID 0x1100 already present */
    int prog_info_len = ((pkt[off + 10] & 0x0F) << 8) | pkt[off + 11];
    int es_pos = off + 12 + prog_info_len;
    int crc_pos = sec_end - 4;
    while (es_pos + 5 <= crc_pos) {
        uint16_t epid = (uint16_t)(((pkt[es_pos + 1] & 0x1F) << 8) | pkt[es_pos + 2]);
        int es_ilen = ((pkt[es_pos + 3] & 0x0F) << 8) | pkt[es_pos + 4];
        if (epid == WFD_LPCM_PID) return;
        es_pos += 5 + es_ilen;
    }

    static const unsigned char lpcm_es[9] = {
        0x83, 0xF1, 0x00, 0xF0, 0x04, 0x83, 0x02, 0x46, 0x3F
    };
    if (sec_end + 9 > 188) {
        /* GStreamer mpegtsmux puts padding in the adaptation field before PMT.
         * Shrink the adaptation field stuffing by 9 bytes and shift payload left.
         */
        if (!(afc & 2) || pkt[4] < 10) return;
        int af_len = pkt[4];
        int payload_start = 5 + af_len;
        int payload_len = 188 - payload_start;
        if (payload_len <= 0 || payload_start < 15) return;
        pkt[4] = (unsigned char)(af_len - 9);
        memmove(pkt + payload_start - 9, pkt + payload_start, (size_t)payload_len);
        off -= 9;
        crc_pos -= 9;
        sec_end -= 9;
    }

    int new_sec_len = sec_len + 9;
    pkt[off + 1] = (unsigned char)((pkt[off + 1] & 0xF0) | ((new_sec_len >> 8) & 0x0F));
    pkt[off + 2] = (unsigned char)(new_sec_len & 0xFF);
    memcpy(pkt + crc_pos, lpcm_es, 9);
    int new_crc_pos = crc_pos + 9;
    uint32_t crc = mpegts_crc32(pkt + off, new_crc_pos - off);
    pkt[new_crc_pos + 0] = (unsigned char)(crc >> 24);
    pkt[new_crc_pos + 1] = (unsigned char)(crc >> 16);
    pkt[new_crc_pos + 2] = (unsigned char)(crc >> 8);
    pkt[new_crc_pos + 3] = (unsigned char)(crc & 0xFF);
    if (new_crc_pos + 4 < 188) {
        memset(pkt + new_crc_pos + 4, 0xFF, (size_t)(188 - (new_crc_pos + 4)));
    }
}

static void mice_lpcm_inspect_ts(MiceLpcmInjector *inj, unsigned char pkt[188]) {
    if (pkt[0] != 0x47) return;
    uint16_t pid = (uint16_t)(((pkt[1] & 0x1F) << 8) | pkt[2]);
    int pusi = (pkt[1] >> 6) & 1;
    int afc = (pkt[3] >> 4) & 3;

    /* Track PCR */
    if ((afc & 2) && pkt[4] >= 7 && (pkt[5] & 0x10)) {
        uint64_t base = ((uint64_t)pkt[6] << 25) |
                        ((uint64_t)pkt[7] << 17) |
                        ((uint64_t)pkt[8] << 9)  |
                        ((uint64_t)pkt[9] << 1)  |
                        ((uint64_t)(pkt[10] >> 7));
        inj->last_pcr_90k = base;
        inj->have_pcr = 1;
    }

    /* Learn PMT PID from PAT */
    if (pid == 0x0000 && pusi && (afc & 1)) {
        int off = 4 + ((afc & 2) ? (1 + pkt[4]) : 0);
        if (off < 175) {
            off += 1 + pkt[off];
            if (off + 12 < 188 && pkt[off] == 0x00) {
                int sec_len = ((pkt[off + 1] & 0x0F) << 8) | pkt[off + 2];
                int end = off + 3 + sec_len - 4;
                for (int p = off + 8; p + 4 <= end && p + 4 <= 188; p += 4) {
                    uint16_t prog = (uint16_t)((pkt[p] << 8) | pkt[p + 1]);
                    if (prog != 0) {
                        inj->pmt_pid = (uint16_t)(((pkt[p + 2] & 0x1F) << 8) | pkt[p + 3]);
                        break;
                    }
                }
            }
        }
    } else if (inj->pmt_pid != 0 && pid == inj->pmt_pid) {
        mice_lpcm_patch_pmt(pkt);
    }
}

static int mice_lpcm_emit_frame(MiceLpcmInjector *inj, MiceRtpEmitFn emit, void *ctx) {
    if (!inj->have_pcr) return 0;

    if (!inj->have_audio_pts) {
        inj->audio_pts = (inj->last_pcr_90k + 4500ULL) & 0x1FFFFFFFFULL;
        inj->have_audio_pts = 1;
    } else {
        int64_t diff = (int64_t)(inj->audio_pts - inj->last_pcr_90k);
        if (diff < -9000 || diff > 18000) { /* >100ms behind or >200ms ahead: re-anchor */
            inj->audio_pts = (inj->last_pcr_90k + 4500ULL) & 0x1FFFFFFFFULL;
        }
    }

    unsigned char pes[20 + WFD_LPCM_FRAME_BYTES];
    uint64_t pts = inj->audio_pts;
    /* PES header (14B) + 2 stuffing + 4B WFD LPCM sub-header = 20B */
    int pes_len = 3 + 5 + 2 + 4 + WFD_LPCM_FRAME_BYTES; /* 1934 */
    pes[0] = 0x00; pes[1] = 0x00; pes[2] = 0x01; pes[3] = 0xBD; /* private_stream_1 */
    pes[4] = (unsigned char)(pes_len >> 8);
    pes[5] = (unsigned char)(pes_len & 0xFF);
    pes[6] = 0x84; /* marker=10, data_alignment_indicator=1 */
    pes[7] = 0x80; /* PTS only */
    pes[8] = 0x07; /* PES_header_data_length = 5 (PTS) + 2 (stuffing) */
    pes[9]  = (unsigned char)(0x21 | (((pts >> 30) & 0x07) << 1));
    pes[10] = (unsigned char)((pts >> 22) & 0xFF);
    pes[11] = (unsigned char)(0x01 | (((pts >> 15) & 0x7F) << 1));
    pes[12] = (unsigned char)((pts >> 7) & 0xFF);
    pes[13] = (unsigned char)(0x01 | ((pts & 0x7F) << 1));
    pes[14] = 0xFF; pes[15] = 0xFF; /* 2 stuffing bytes per WFD */
    pes[16] = 0xA0; pes[17] = 0x06; pes[18] = 0x00; pes[19] = 0x11; /* WFD LPCM 48kHz 16b 2ch */
    memcpy(pes + 20, inj->pcm_buf, WFD_LPCM_FRAME_BYTES);

    inj->audio_pts = (inj->audio_pts + 900ULL) & 0x1FFFFFFFFULL;
    inj->audio_frames++;

    int total = 20 + WFD_LPCM_FRAME_BYTES;
    int off = 0;
    while (off < total) {
        unsigned char ts[188];
        int rem = total - off;
        int first = (off == 0);
        ts[0] = 0x47;
        ts[1] = (unsigned char)((first ? 0x40 : 0x00) | ((WFD_LPCM_PID >> 8) & 0x1F));
        ts[2] = (unsigned char)(WFD_LPCM_PID & 0xFF);
        if (rem >= 184) {
            ts[3] = (unsigned char)(0x10 | (inj->audio_cc & 0x0F));
            memcpy(ts + 4, pes + off, 184);
            off += 184;
        } else {
            int pad = 184 - rem;
            ts[3] = (unsigned char)(0x30 | (inj->audio_cc & 0x0F));
            ts[4] = (unsigned char)(pad - 1);
            if (pad >= 2) {
                ts[5] = 0x00;
                if (pad > 2) memset(ts + 6, 0xFF, (size_t)(pad - 2));
            }
            memcpy(ts + 4 + pad, pes + off, (size_t)rem);
            off += rem;
        }
        inj->audio_cc = (uint8_t)((inj->audio_cc + 1) & 0x0F);
        if (mice_lpcm_push_ts(inj, ts, emit, ctx) < 0) return -1;
    }
    return 0;
}

static int mice_lpcm_drain_audio(MiceLpcmInjector *inj, MiceRtpEmitFn emit, void *ctx) {
    if (!inj->enabled || inj->pcm_fd < 0) return 0;
    int frames = 0;
    while (frames < 16) {
        ssize_t n = read(inj->pcm_fd, inj->pcm_buf + inj->pcm_len,
                         (size_t)(WFD_LPCM_FRAME_BYTES - inj->pcm_len));
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            if (errno == EINTR) continue;
            return 0;
        }
        if (n == 0) break;
        inj->pcm_len += (int)n;
        if (inj->pcm_len == WFD_LPCM_FRAME_BYTES) {
            inj->pcm_len = 0;
            if (mice_lpcm_emit_frame(inj, emit, ctx) < 0) return -1;
            frames++;
        }
    }
    return frames;
}

static int mice_lpcm_feed_video_rtp(MiceLpcmInjector *inj, const unsigned char *rtp, int len,
                                    MiceRtpEmitFn emit, void *ctx) {
    if (!inj->enabled) return emit(ctx, rtp, len);
    if (len < 12 + 188 || ((len - 12) % 188) != 0) return emit(ctx, rtp, len);

    if (!inj->have_rtp_hdr) {
        inj->rtp_seq = (uint16_t)(((uint16_t)rtp[2] << 8) | rtp[3]);
        inj->ssrc = ((uint32_t)rtp[8] << 24) | ((uint32_t)rtp[9] << 16) |
                    ((uint32_t)rtp[10] << 8) | rtp[11];
        inj->have_rtp_hdr = 1;
    }
    inj->rtp_ts = ((uint32_t)rtp[4] << 24) | ((uint32_t)rtp[5] << 16) |
                  ((uint32_t)rtp[6] << 8) | rtp[7];

    int nts = (len - 12) / 188;
    for (int i = 0; i < nts; i++) {
        unsigned char pkt[188];
        memcpy(pkt, rtp + 12 + i * 188, 188);
        mice_lpcm_inspect_ts(inj, pkt);
        if (mice_lpcm_push_ts(inj, pkt, emit, ctx) < 0) return -1;
    }
    if (mice_lpcm_drain_audio(inj, emit, ctx) < 0) return -1;
    return 0;
}

#endif
