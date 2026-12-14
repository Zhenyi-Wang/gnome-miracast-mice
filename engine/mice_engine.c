/*
 * MS-MICE 实验 F：RTSP→媒体启动环节修正版（在 exp_e 真机打通的 PIN 流程之上）。
 *
 * 相对 exp_e 的修正（依据 Miracast v2.3 §6.4.4/§6.4.7 与旧真机日志）：
 *   1. RTSP 分帧严格化：Content-Length 只认纯数字、拒绝负数/非数字/超上限；
 *      消息按首行分类（请求/响应），不再对全文 strstr；不丢字节、输出 NUL 预留。
 *   2. 不对 RTSP 响应回 200；每个 Source 请求带 CSeq（旧 GET_PARAMETER 漏 CSeq），
 *      响应按 CSeq 匹配，沿途可应答交错到达的 sink OPTIONS（M2）。
 *   3. M4 为 video-only（§6.4.4 第 2 款：不得带 wfd-audio-codecs/wfd2-audio-codecs），
 *      保留真机已接受的 wfd2_video_formats（H264 RHP2 level4.2，VESA bit2=1024x768p30）。
 *   4. M6 SETUP 用 sink 实际宣告的 client_port 发媒体，不盲猜；SETUP 响应公告的
 *      server_port 本地真实试绑定后交给 udpsink bind-port，不公告未使用的口。
 *   5. §6.4.7：收到 sink PLAY（M7）并回 200 之后才启动媒体；没有 PLAY/收到 4xx/500
 *      不起流、不打印成功。gst 不经 shell，exec argv；检测 exec 失败与子进程早退，
 *      退出时 kill + waitpid 清理。实验窗口 60s；每 ~15s 发带 Session 的 keepalive。
 *   6. PIN 文件路径由 MICE_PIN_FILE 环境变量控制（缺省 /tmp/pin.txt 兼容旧行为），
 *      不回显 PIN 本体。
 *
 * 用法: ./mice-engine <device_ip> [pin]
 *   pin 若给出则自动注入，否则读 MICE_PIN_FILE（缺省 /tmp/pin.txt）
 *
 * Linux 编译: gcc -O1 -o exp_f msmice_exp_f.c -lssl -lcrypto
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <signal.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <stdint.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <openssl/ssl.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include "mice_rtp_dtls.h"
#include "mice_lpcm_inject.h"
#include <openssl/sha.h>

#define MICE_PORT 7250
#define RTSP_PORT 7236
static unsigned char g_source_id[16];
static char g_session_id[32] = "100000001";

static void hexdump(const char *tag, const unsigned char *d, int n) {
    printf("%s (%d bytes):\n", tag, n);
    for (int i = 0; i < n; i += 16) {
        printf("  %04x  ", i);
        for (int j = 0; j < 16 && i + j < n; j++) printf("%02x ", d[i + j]);
        printf("\n");
    }
}

static int tlv_build(unsigned char *out, unsigned char type, const unsigned char *val, int vlen) {
    out[0] = type;
    out[1] = (unsigned char)(vlen >> 8);
    out[2] = (unsigned char)(vlen & 0xff);
    memcpy(out + 3, val, vlen);
    return 3 + vlen;
}

/* Size 字段 = 完整报文长度（含 Size 2 字节本身） */
static int mice_msg(unsigned char *msg, unsigned char cmd, const unsigned char *payload, int plen) {
    int total = 4 + plen;
    msg[0] = (unsigned char)(total >> 8);
    msg[1] = (unsigned char)(total & 0xff);
    msg[2] = 0x01;
    msg[3] = cmd;
    memcpy(msg + 4, payload, plen);
    return total;
}

static void send_mice(int fd, unsigned char *msg, int len) {
    printf(">> TX cmd=0x%02x Size=%d\n", msg[3], (msg[0] << 8) | msg[1]);
    hexdump(">> MICE TX", msg, len < 96 ? len : 96);
    if (send(fd, msg, len, 0) < 0) perror("send");
}

static int tcp_connect(const char *device_ip) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons(MICE_PORT);
    inet_pton(AF_INET, device_ip, &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof(a)) < 0) { perror("connect"); exit(1); }
    struct timeval tv = {15, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

/* 把 DTLS 引擎产出的 record(s) 全部封装成 SECURITY_HANDSHAKE 消息发出 */
static void flush_dtls(SSL *ssl, BIO *wbio, int fd) {
    char buf[16384];
    int n;
    while ((n = BIO_read(wbio, buf, sizeof(buf))) > 0) {
        unsigned char msg[16384 + 128];
        unsigned char tlv[16384 + 64];
        int tlen = tlv_build(tlv, 0x04, (unsigned char *)buf, n);
        tlen += tlv_build(tlv + tlen, 0x03, g_source_id, 16);
        int len = mice_msg(msg, 0x03, tlv, tlen);
        printf(">> SECURITY_HANDSHAKE (%d DTLS bytes)\n", n);
        send_mice(fd, msg, len);
    }
}

/* 解析收到的 SECURITY_HANDSHAKE/PIN_RESPONSE 里的密文 → 喂给 DTLS 引擎 */
static void feed_dtls(SSL *ssl, const unsigned char *buf, int n, BIO *rbio) {
    if (n < 4) return;
    if (buf[3] == 0x03) {
        int off = 4, size = (buf[0] << 8) | buf[1];
        while (off + 3 <= size) {
            unsigned char tt = buf[off];
            int tl = (buf[off + 1] << 8) | buf[off + 2];
            if (tt == 0x04 && tl > 0) BIO_write(rbio, buf + off + 3, tl);
            off += 3 + tl;
        }
    } else {
        int size = (buf[0] << 8) | buf[1];
        if (size > 4 && n >= size) BIO_write(rbio, buf + 4, size - 4);
    }
}


/* ==================== WFD RTSP 会话（M1-M7，严格分帧版） ==================== */
#define RTSP_BUF            32768   /* 接收缓冲（跨调用累积） */
#define RTSP_BODY_MAX       16384   /* 单条消息 body 上限，超出即拒 */
#define RTSP_STEP_TIMEOUT_MS 10000  /* 每步等待上限 */
#define RTSP_KEEPALIVE_MS    10000  /* 媒体期 keepalive 间隔（早于 timeout=30） */
#define RTSP_SESSION_TOTAL_S 0      /* 0=无超时上限（商业长连）；可用 MSMICE_DURATION_S 覆盖 */
#define WFD_SESSION_ID g_session_id

enum {
    RTSP_NONE = 0,     /* 需要更多字节 */
    RTSP_REQUEST,
    RTSP_RESPONSE,
    RTSP_TIMEOUT,      /* 截止时间内未凑齐完整消息 */
    RTSP_CLOSED,       /* 对端关闭 / IO 错误 */
    RTSP_BADMSG,       /* 头超限 / Content-Length 非法、负数、超上限 / CSeq 非法 */
    RTSP_TOOBIG,       /* 完整消息放不下调用方缓冲（未消费，不丢字节） */
};

typedef struct {
    int  kind;
    char method[16];       /* 请求方法（按首行识别） */
    int  status;           /* 响应状态码；请求为 0 */
    int  cseq;             /* -1 = 头缺失 */
    int  clen;             /* body 长度 */
    int  total;            /* 完整消息长度 = 头 + body */
    int  has_session;
    char session[80];      /* Session 头（截去 ';timeout=...' 等） */
    int  client_port;      /* SETUP Transport 的 client_port= 首端口；-1 = 无 */
    char first_line[96];
} RtspMsg;

static unsigned char rtsp_rx[RTSP_BUF];
static int rtsp_rx_len = 0;

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

static long min_ms(long a, long b) { return a < b ? a : b; }

/* 大小写不敏感前缀比较（定长，不依赖 NUL） */
static int ci_prefix(const char *s, const char *pfx, int n) {
    for (int i = 0; i < n; i++)
        if (tolower((unsigned char)s[i]) != tolower((unsigned char)pfx[i])) return -1;
    return 0;
}

/* 行 [ls, ls+ll) 是否为给定头名（容忍冒号前空格）；命中时返回去空格后的值区 */
static const char *header_value(const char *ls, int ll, const char *name, int *vlen) {
    int nl = (int)strlen(name);
    if (ll < nl || ci_prefix(ls, name, nl) != 0) return NULL;
    int i = nl;
    while (i < ll && (ls[i] == ' ' || ls[i] == '\t')) i++;
    if (i >= ll || ls[i] != ':') return NULL;
    i++;
    while (i < ll && (ls[i] == ' ' || ls[i] == '\t')) i++;
    int e = ll;
    while (e > i && (ls[e - 1] == ' ' || ls[e - 1] == '\t')) e--;
    *vlen = e - i;
    return ls + i;
}

/* 严格无符号十进制：仅数字、至少 1 位；溢出/空串/杂字符一律 -1 */
static int parse_uint_strict(const char *s, const char *end, int *out) {
    long v = 0;
    if (s >= end) return -1;
    for (; s < end; s++) {
        if (*s < '0' || *s > '9') return -1;
        v = v * 10 + (*s - '0');
        if (v > 1000000000L) return -1;
    }
    *out = (int)v;
    return 0;
}

/*
 * 从 rtsp_rx 提取一条完整 RTSP 消息（头以 \r\n\r\n 结尾，body 按 Content-Length）。
 * 返回 RTSP_REQUEST/RTSP_RESPONSE 时 m 填好；out 非空则把整条消息复制进去并加 NUL
 * （outsz 必须 >= total+1，否则返回 RTSP_TOOBIG 且不消费——不丢字节）。
 * Content-Length 非纯数字/负数/超上限/两条矛盾 → RTSP_BADMSG，缓冲不动。
 */
static int rtsp_extract(RtspMsg *m, char *out, int outsz) {
    memset(m, 0, sizeof(*m));
    m->cseq = -1;
    m->client_port = -1;
    if (rtsp_rx_len < 4) return RTSP_NONE;
    char *end = memmem(rtsp_rx, rtsp_rx_len, "\r\n\r\n", 4);
    if (!end) {
        if (rtsp_rx_len >= RTSP_BUF) return RTSP_BADMSG; /* 头部撑爆缓冲 */
        return RTSP_NONE;
    }
    int hlen = (int)(end - (char *)rtsp_rx) + 4;

    /* 逐行扫 header 区，严格解析 Content-Length / CSeq / Session */
    int clen = -1, saw_cl = 0, cseq = -1;
    int line_start = 0;
    for (int i = 0; i <= hlen - 2; i++) {
        if (rtsp_rx[i] == '\r' && rtsp_rx[i + 1] == '\n') {
            const char *ls = (const char *)rtsp_rx + line_start;
            int ll = i - line_start;
            if (ll > 0) {
                int vl = 0;
                const char *v = header_value(ls, ll, "content-length", &vl);
                if (v) {
                    int val;
                    if (parse_uint_strict(v, v + vl, &val) != 0) {
                        printf("[!] 非法 Content-Length（负数/非数字/越界）→ 拒收\n");
                        return RTSP_BADMSG;
                    }
                    if (val > RTSP_BODY_MAX) {
                        printf("[!] Content-Length=%d 超上限 %d → 拒收\n", val, RTSP_BODY_MAX);
                        return RTSP_BADMSG;
                    }
                    if (saw_cl && clen != val) {
                        printf("[!] 两条矛盾的 Content-Length（%d/%d）→ 拒收\n", clen, val);
                        return RTSP_BADMSG;
                    }
                    clen = val;
                    saw_cl = 1;
                } else if ((v = header_value(ls, ll, "cseq", &vl)) != NULL) {
                    int val;
                    if (parse_uint_strict(v, v + vl, &val) != 0) {
                        printf("[!] 非法 CSeq → 拒收\n");
                        return RTSP_BADMSG;
                    }
                    cseq = val;
                } else if ((v = header_value(ls, ll, "session", &vl)) != NULL && vl > 0) {
                    const char *sc = memchr(v, ';', vl);
                    if (sc) vl = (int)(sc - v);
                    if (vl >= (int)sizeof(m->session)) vl = (int)sizeof(m->session) - 1;
                    memcpy(m->session, v, vl);
                    m->session[vl] = 0;
                    m->has_session = 1;
                }
            }
            line_start = i + 2;
            i++; /* 跳过 \n */
        }
    }
    if (!saw_cl) clen = 0;
    int total = hlen + clen;
    if (total > RTSP_BUF) return RTSP_BADMSG;
    if (rtsp_rx_len < total) return RTSP_NONE; /* 等 body 凑齐 */

    /* 首行分类：RTSP/ 开头 = 响应，否则 = 请求（不按全文 strstr） */
    int flen = 0;
    while (flen < hlen - 2 && rtsp_rx[flen] != '\r' && flen < (int)sizeof(m->first_line) - 1) flen++;
    memcpy(m->first_line, rtsp_rx, flen);
    m->first_line[flen] = 0;

    if (!strncmp(m->first_line, "RTSP/", 5)) {
        m->kind = RTSP_RESPONSE;
        const char *p = m->first_line + 5;
        while (*p && *p != ' ') p++;
        while (*p == ' ') p++;
        const char *e = p;
        while (*e >= '0' && *e <= '9') e++;
        int st;
        if (parse_uint_strict(p, e, &st) == 0) m->status = st;
    } else {
        m->kind = RTSP_REQUEST;
        const char *sp = memchr(m->first_line, ' ', (size_t)flen);
        int ml = sp ? (int)(sp - m->first_line) : flen;
        if (ml >= (int)sizeof(m->method)) ml = (int)sizeof(m->method) - 1;
        memcpy(m->method, m->first_line, (size_t)ml);
        m->method[ml] = 0;
        /* SETUP：Transport 里的 client_port=（只在 header 区找） */
        if (!strcmp(m->method, "SETUP")) {
            for (int i = 0; i + 12 <= hlen; i++) {
                if (ci_prefix((const char *)rtsp_rx + i, "client_port=", 12) == 0) {
                    const char *v = (const char *)rtsp_rx + i + 12;
                    const char *e = v;
                    while (*e >= '0' && *e <= '9') e++;
                    int val;
                    if (parse_uint_strict(v, e, &val) == 0) m->client_port = val;
                    break;
                }
            }
        }
    }
    m->cseq = cseq;
    m->clen = clen;
    m->total = total;

    if (out) {
        if (outsz < total + 1) return RTSP_TOOBIG; /* 不消费，不丢字节 */
        memcpy(out, rtsp_rx, (size_t)total);
        out[total] = 0;
    }
    memmove(rtsp_rx, rtsp_rx + total, (size_t)(rtsp_rx_len - total));
    rtsp_rx_len -= total;
    return m->kind;
}

/* pump 到一条完整消息 / 超时 / 关闭 / 媒体 UDP 可读；deadline 为单调毫秒 */
static int rtsp_pump_ex(int conn, int media_fd, RtspMsg *m, char *out, int outsz, long deadline) {
    for (;;) {
        int k = rtsp_extract(m, out, outsz);
        if (k != RTSP_NONE) return k;
        long now = now_ms();
        if (now >= deadline) return RTSP_TIMEOUT;
        long remain = deadline - now;
        struct timeval tv = {remain / 1000, (remain % 1000) * 1000};
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(conn, &rf);
        int mx = conn;
        if (media_fd >= 0) {
            FD_SET(media_fd, &rf);
            if (media_fd > mx) mx = media_fd;
        }
        int r = select(mx + 1, &rf, NULL, NULL, &tv);
        if (r < 0) {
            if (errno == EINTR) continue;
            return RTSP_CLOSED;
        }
        if (r == 0) continue; /* 回去复核 deadline / 缓冲 */
        if (media_fd >= 0 && FD_ISSET(media_fd, &rf)) {
            if (!FD_ISSET(conn, &rf)) return RTSP_TIMEOUT; /* 外层立刻转发媒体 */
        }
        if (FD_ISSET(conn, &rf)) {
            int n = (int)recv(conn, rtsp_rx + rtsp_rx_len, RTSP_BUF - rtsp_rx_len, 0);
            if (n == 0) return RTSP_CLOSED;
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                return RTSP_CLOSED;
            }
            rtsp_rx_len += n;
        }
    }
}

static int rtsp_pump(int conn, RtspMsg *m, char *out, int outsz, long deadline) {
    return rtsp_pump_ex(conn, -1, m, out, outsz, deadline);
}

static int rtsp_send_all(int conn, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(conn, buf + off, len - off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

#define RTSP_TX_LOG_MAX 700
static int rtsp_tx(int conn, const char *buf) {
    printf("--- RTSP TX ---\n%.*s%s\n", RTSP_TX_LOG_MAX, buf,
           strlen(buf) > RTSP_TX_LOG_MAX ? "...\n" : "");
    return rtsp_send_all(conn, buf, strlen(buf));
}

/* ---- Source 请求侧：CSeq 计数 + 待匹配响应 ---- */
/* ---- 视频模式表（Miracast v2.3 Table 34 CEA / Table 35 VESA 渐进式模式） ---- */
typedef enum { TBL_CEA = 0, TBL_VESA = 1 } VideoTable;
typedef struct {
    VideoTable tbl;
    int bit;
    int w, h, fps;
} WfdVideoMode;

static const WfdVideoMode WFD_MODES[] = {
    /* CEA Table 34 (progressive) */
    {TBL_CEA,  0,  640,  480, 60},
    {TBL_CEA,  1,  720,  480, 60},
    {TBL_CEA,  3,  720,  576, 50},
    {TBL_CEA,  5, 1280,  720, 30},
    {TBL_CEA,  6, 1280,  720, 60},
    {TBL_CEA,  7, 1920, 1080, 30},
    {TBL_CEA,  8, 1920, 1080, 60},
    {TBL_CEA, 10, 1280,  720, 25},
    {TBL_CEA, 11, 1280,  720, 50},
    {TBL_CEA, 12, 1920, 1080, 25},
    {TBL_CEA, 13, 1920, 1080, 50},
    {TBL_CEA, 15, 1280,  720, 24},
    {TBL_CEA, 16, 1920, 1080, 24},
    /* VESA Table 35 (progressive) */
    {TBL_VESA,  0,  800,  600, 30},
    {TBL_VESA,  1,  800,  600, 60},
    {TBL_VESA,  2, 1024,  768, 30},
    {TBL_VESA,  3, 1024,  768, 60},
    {TBL_VESA,  4, 1152,  864, 30},
    {TBL_VESA,  5, 1152,  864, 60},
    {TBL_VESA,  6, 1280,  768, 30},
    {TBL_VESA,  7, 1280,  768, 60},
    {TBL_VESA,  8, 1280,  800, 30},
    {TBL_VESA,  9, 1280,  800, 60},
    {TBL_VESA, 10, 1360,  768, 30},
    {TBL_VESA, 11, 1360,  768, 60},
    {TBL_VESA, 12, 1366,  768, 30},
    {TBL_VESA, 13, 1366,  768, 60},
    {TBL_VESA, 14, 1280, 1024, 30},
    {TBL_VESA, 15, 1280, 1024, 60},
    {TBL_VESA, 16, 1400, 1050, 30},
    {TBL_VESA, 17, 1400, 1050, 60},
    {TBL_VESA, 18, 1440,  900, 30},
    {TBL_VESA, 19, 1440,  900, 60},
    {TBL_VESA, 20, 1600,  900, 30},
    {TBL_VESA, 21, 1600,  900, 60},
    {TBL_VESA, 22, 1600, 1200, 30},
    {TBL_VESA, 23, 1600, 1200, 60},
    {TBL_VESA, 24, 1680, 1024, 30},
    {TBL_VESA, 25, 1680, 1024, 60},
    {TBL_VESA, 26, 1680, 1050, 30},
    {TBL_VESA, 27, 1680, 1050, 60},
    {TBL_VESA, 28, 1920, 1200, 30},
    {TBL_VESA, 29, 1920, 1200, 60},
};

typedef struct { char name[32]; int w, h, fps; char cea[24], vesa[24]; } ResPreset;
static ResPreset g_selected_res = {"800p60", 1280, 800, 60, "000000000000", "000000000200"};
static const ResPreset *g_res = &g_selected_res;

static const ResPreset LEGACY_PRESETS[] = {
    {"800p60",  1280, 800,  60, "000000000000", "000000000200"}, /* VESA 9  */
    {"800p30",  1280, 800,  30, "000000000000", "000000000100"}, /* VESA 8  */
    {"1200p30", 1600, 1200, 30, "000000000000", "000000400000"}, /* VESA 22 */
    {"720p30",  1280, 720,  30, "000000000020", "000000000000"}, /* CEA 5   */
    {"720p60",  1280, 720,  60, "000000000040", "000000000000"}, /* CEA 6   */
    {"1080p30", 1920, 1080, 30, "000000000080", "000000000000"}, /* CEA 7   */
    {"1080p60", 1920, 1080, 60, "000000000100", "000000000000"}, /* CEA 8   */
};

static const ResPreset *pick_preset(const char *want) {
    if (!want || !want[0] || !strcmp(want, "auto")) {
        g_selected_res = LEGACY_PRESETS[0];
        return &g_selected_res;
    }
    for (size_t i = 0; i < sizeof(LEGACY_PRESETS)/sizeof(LEGACY_PRESETS[0]); i++) {
        if (!strcmp(LEGACY_PRESETS[i].name, want)) {
            g_selected_res = LEGACY_PRESETS[i];
            return &g_selected_res;
        }
    }
    int w = 0, h = 0, fps = 30;
    if (sscanf(want, "%dx%d@%d", &w, &h, &fps) >= 2 && w >= 320 && h >= 240 && fps >= 15 && fps <= 120) {
        snprintf(g_selected_res.name, sizeof(g_selected_res.name), "%dx%d@%d", w, h, fps);
        g_selected_res.w = w; g_selected_res.h = h; g_selected_res.fps = fps;
        for (size_t i = 0; i < sizeof(WFD_MODES)/sizeof(WFD_MODES[0]); i++) {
            if (WFD_MODES[i].w == w && WFD_MODES[i].h == h && WFD_MODES[i].fps == fps) {
                uint64_t bitval = 1ULL << WFD_MODES[i].bit;
                snprintf(g_selected_res.cea, sizeof(g_selected_res.cea), "%012llx",
                         (unsigned long long)(WFD_MODES[i].tbl == TBL_CEA ? bitval : 0ULL));
                snprintf(g_selected_res.vesa, sizeof(g_selected_res.vesa), "%012llx",
                         (unsigned long long)(WFD_MODES[i].tbl == TBL_VESA ? bitval : 0ULL));
                return &g_selected_res;
            }
        }
        /* 自定义非标准表档位：先占位 720p30，M3 到后再贴合设备已置位最接近 bit */
        snprintf(g_selected_res.cea, sizeof(g_selected_res.cea), "000000000000");
        snprintf(g_selected_res.vesa, sizeof(g_selected_res.vesa), "000000000000");
        return &g_selected_res;
    }
    printf("[!] 未知预设 %s，用 %s\n", want, LEGACY_PRESETS[0].name);
    g_selected_res = LEGACY_PRESETS[0];
    return &g_selected_res;
}

/* 解析 M3 响应中的 wfd2_video_formats / wfd_video_formats，累积设备支持的 CEA/VESA 位图 */
static int parse_m3_video_formats(const char *resp, uint64_t *cea_out, uint64_t *vesa_out) {
    *cea_out = 0;
    *vesa_out = 0;
    const char *p = strcasestr(resp, "wfd2_video_formats:");
    int is_r2 = 1;
    if (!p) {
        p = strcasestr(resp, "wfd_video_formats:");
        is_r2 = 0;
    }
    if (!p) return -1;
    p = strchr(p, ':');
    if (!p) return -1;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    const char *eol = strpbrk(p, "\r\n");
    size_t len = eol ? (size_t)(eol - p) : strlen(p);
    if (len == 0 || !strncasecmp(p, "none", 4)) return -1;

    char line[1024];
    if (len >= sizeof(line)) len = sizeof(line) - 1;
    memcpy(line, p, len);
    line[len] = 0;

    char *toks[128];
    int nt = 0;
    char *save = NULL;
    for (char *t = strtok_r(line, " \t", &save); t && nt < 128; t = strtok_r(NULL, " \t", &save))
        toks[nt++] = t;

    int found = 0;
    /* wfd2_video_formats: native(1) [num_codecs(1)] profile(1) level(1) cea(1) vesa(1) hh(1) ...
     * 兼容 R2: native profile level cea vesa hh (每组 10/11 个字段，从 cea/vesa 10~12位hex识别) */
    for (int i = 0; i + 4 < nt; i++) {
        size_t l0 = strlen(toks[i]), l1 = strlen(toks[i+1]), l2 = strlen(toks[i+2]);
        size_t l3 = strlen(toks[i+3]), l4 = strlen(toks[i+4]);
        int hex_w = is_r2 ? 12 : 8;
        if (l0 == 2 && l1 == 2 && l2 == 4 && (int)l3 >= 8 && (int)l3 <= 12 && (int)l4 >= 8 && (int)l4 <= 12) {
            (void)hex_w;
            *cea_out  |= strtoull(toks[i+3], NULL, 16);
            *vesa_out |= strtoull(toks[i+4], NULL, 16);
            found = 1;
        } else if (!is_r2 && l0 == 2 && l1 == 2 && l2 == 8 && l3 == 8 && l4 == 8) {
            *cea_out  |= strtoull(toks[i+2], NULL, 16);
            *vesa_out |= strtoull(toks[i+3], NULL, 16);
            found = 1;
        }
    }
    return found ? 0 : -1;
}

/* 基于 M3 支持位图与源屏尺寸自动选出最优分辨率/帧率（通用打分） */
static void negotiate_m3_resolution(const char *m3_resp) {
    uint64_t cea_mask = 0, vesa_mask = 0;
    if (parse_m3_video_formats(m3_resp, &cea_mask, &vesa_mask) != 0) {
        printf("[~] M3 未提供可解析的 video_formats，沿用 %s (%dx%d@%d)\n",
               g_res->name, g_res->w, g_res->h, g_res->fps);
        return;
    }
    printf("[+] M3 能力解码: CEA=0x%llx, VESA=0x%llx\n",
           (unsigned long long)cea_mask, (unsigned long long)vesa_mask);
    printf("EVENT:M3_VIDEO cea=0x%llx vesa=0x%llx\n",
           (unsigned long long)cea_mask, (unsigned long long)vesa_mask);
    fflush(stdout);

    const char *want = getenv("MSMICE_RES");
    if (want && want[0] && strcmp(want, "auto") != 0) {
        /* 用户显式指定时校验 M3 是否支持；若为自定义分辨率(cea/vesa均0)则自动贴合最接近的M3置位bit */
        uint64_t want_cea = strtoull(g_res->cea, NULL, 16);
        uint64_t want_vesa = strtoull(g_res->vesa, NULL, 16);
        if (want_cea == 0 && want_vesa == 0) {
            const WfdVideoMode *near = NULL;
            double best_d = 1e18;
            for (size_t i = 0; i < sizeof(WFD_MODES)/sizeof(WFD_MODES[0]); i++) {
                const WfdVideoMode *m = &WFD_MODES[i];
                uint64_t mask = (m->tbl == TBL_CEA) ? cea_mask : vesa_mask;
                if (!(mask & (1ULL << m->bit))) continue;
                double d = (double)((m->w - g_selected_res.w) * (m->w - g_selected_res.w) +
                                    (m->h - g_selected_res.h) * (m->h - g_selected_res.h)) +
                           (double)((m->fps - g_selected_res.fps) * (m->fps - g_selected_res.fps)) * 200.0;
                if (d < best_d) { best_d = d; near = m; }
            }
            if (near) {
                uint64_t bv = 1ULL << near->bit;
                snprintf(g_selected_res.cea, sizeof(g_selected_res.cea), "%012llx",
                         (unsigned long long)(near->tbl == TBL_CEA ? bv : 0ULL));
                snprintf(g_selected_res.vesa, sizeof(g_selected_res.vesa), "%012llx",
                         (unsigned long long)(near->tbl == TBL_VESA ? bv : 0ULL));
            } else {
                snprintf(g_selected_res.cea, sizeof(g_selected_res.cea), "000000000020");
            }
        } else if ((want_cea && (cea_mask & want_cea) != want_cea) ||
            (want_vesa && (vesa_mask & want_vesa) != want_vesa)) {
            printf("[!] 警告: 显式指定 %s 但 M3 未置位对应 bit (cea=0x%llx/0x%llx, vesa=0x%llx/0x%llx)\n",
                   g_res->name,
                   (unsigned long long)want_cea, (unsigned long long)cea_mask,
                   (unsigned long long)want_vesa, (unsigned long long)vesa_mask);
        }
        return;
    }

    int src_w = 1280, src_h = 800;
    const char *sw = getenv("MSMICE_SRC_W"), *sh = getenv("MSMICE_SRC_H");
    if (sw && atoi(sw) > 0) src_w = atoi(sw);
    if (sh && atoi(sh) > 0) src_h = atoi(sh);
    double src_ar = (double)src_w / (double)src_h;

    const WfdVideoMode *best = NULL;
    double best_score = -1e18;
    for (size_t i = 0; i < sizeof(WFD_MODES)/sizeof(WFD_MODES[0]); i++) {
        const WfdVideoMode *m = &WFD_MODES[i];
        uint64_t mask = (m->tbl == TBL_CEA) ? cea_mask : vesa_mask;
        if (!(mask & (1ULL << m->bit))) continue;
        if (m->w > 1920 || m->h > 1200) continue; /* level 4.2 渐进式上限 */

        double ar = (double)m->w / (double)m->h;
        double ar_diff = (ar > src_ar) ? (ar - src_ar) / src_ar : (src_ar - ar) / src_ar;
        /* 通用打分：高清(>=1280w)与宽高比贴合度 > 60fps 顺滑度 > 接近源屏像素数 */
        double score = 0.0;
        if (m->w >= 1280) score += 4000.0;
        score -= ar_diff * 10000.0;
        score += (m->fps >= 60 ? 1500.0 : (m->fps >= 50 ? 1100.0 : (double)m->fps * 20.0));
        double pixels = (double)m->w * (double)m->h;
        double src_pixels = (double)src_w * (double)src_h;
        if (pixels <= src_pixels * 1.15)
            score += pixels / 2000.0;
        else
            score += src_pixels / 2000.0 - (pixels - src_pixels) / 5000.0;

        if (score > best_score) {
            best_score = score;
            best = m;
        }
    }

    if (best) {
        snprintf(g_selected_res.name, sizeof(g_selected_res.name), "auto:%dx%d@%d", best->w, best->h, best->fps);
        g_selected_res.w = best->w;
        g_selected_res.h = best->h;
        g_selected_res.fps = best->fps;
        uint64_t bitval = 1ULL << best->bit;
        snprintf(g_selected_res.cea, sizeof(g_selected_res.cea), "%012llx",
                 (unsigned long long)(best->tbl == TBL_CEA ? bitval : 0ULL));
        snprintf(g_selected_res.vesa, sizeof(g_selected_res.vesa), "%012llx",
                 (unsigned long long)(best->tbl == TBL_VESA ? bitval : 0ULL));
        printf("[+] 自动选档（源屏 %dx%d）: %s (%s bit%d, cea=%s, vesa=%s)\n",
               src_w, src_h, g_selected_res.name,
               best->tbl == TBL_CEA ? "CEA" : "VESA", best->bit,
               g_selected_res.cea, g_selected_res.vesa);
    } else {
        printf("[!] M3 无可用渐进式交集，回退保底 1280x720@30 (CEA bit5)\n");
        g_selected_res = LEGACY_PRESETS[3];
    }
}

static char g_audio_codec[64] = "";

static void negotiate_m3_audio(const char *m3_resp) {
    g_audio_codec[0] = 0;
    const char *aud_on = getenv("MSMICE_AUDIO");
    if (!aud_on || aud_on[0] != '1') return;

    const char *p = strcasestr(m3_resp, "wfd2_audio_codecs:");
    if (!p) p = strcasestr(m3_resp, "wfd_audio_codecs:");
    if (!p) {
        printf("[~] M3 未返回 audio_codecs，回退 video-only\n");
        return;
    }
    const char *eol = strpbrk(p, "\r\n");
    size_t len = eol ? (size_t)(eol - p) : strlen(p);
    char line[512];
    if (len >= sizeof(line)) len = sizeof(line) - 1;
    memcpy(line, p, len);
    line[len] = 0;

    if (strcasestr(line, "AAC")) {
        snprintf(g_audio_codec, sizeof(g_audio_codec), "AAC 00000001 00");
        printf("[+] M3 音频协商: AAC (48kHz 2ch, %s)\n", g_audio_codec);
    } else if (strcasestr(line, "LPCM")) {
        snprintf(g_audio_codec, sizeof(g_audio_codec), "LPCM 00000002 00");
        printf("[+] M3 音频协商: LPCM (48kHz 2ch, %s，使用 WFD LPCM TS 注入器)\n", g_audio_codec);
    } else {
        printf("[~] M3 audio_codecs 无 AAC/LPCM (%s)，保持 video-only\n", line);
    }
}

enum { PEND_NONE = 0, PEND_M1, PEND_GP, PEND_M4, PEND_M5, PEND_KA };
static int g_pend_cseq = -1;
static int g_pend_tag = PEND_NONE;
static int g_next_cseq = 2;

static int send_and_track(int conn, const char *msg, int tag) {
    if (rtsp_tx(conn, msg) != 0) return -1;
    const char *c = strstr(msg, "CSeq: ");
    g_pend_cseq = c ? atoi(c + 6) : -1;
    g_pend_tag = tag;
    return 0;
}

static void pend_clear(void) { g_pend_cseq = -1; g_pend_tag = PEND_NONE; }

static volatile sig_atomic_t g_stop_requested = 0;
static void on_stop_signal(int sig) { (void)sig; g_stop_requested = 1; }

/* ---- 媒体子进程管理 ---- */
static pid_t g_media_pid = -1;

static int media_poll_exit(int *exit_code, int *signum) {
    if (g_media_pid <= 0) return 0;
    int st;
    pid_t r = waitpid(g_media_pid, &st, WNOHANG);
    if (r != g_media_pid) return 0;
    g_media_pid = -1;
    if (WIFEXITED(st)) *exit_code = WEXITSTATUS(st);
    else if (WIFSIGNALED(st)) *signum = WTERMSIG(st);
    return 1;
}

static void media_stop(void) {
    pid_t pid = g_media_pid;
    if (pid <= 0) return;
    g_media_pid = -1;
    kill(pid, SIGTERM);
    int st;
    for (int i = 0; i < 40; i++) { /* 最多等 ~2s */
        if (waitpid(pid, &st, WNOHANG) == pid) {
            printf("[+] 媒体进程 %d 已清理\n", (int)pid);
            return;
        }
        usleep(50000);
    }
    kill(pid, SIGKILL);
    waitpid(pid, &st, 0);
    printf("[+] 媒体进程 %d 未响应 TERM，已 KILL 清理\n", (int)pid);
}

static char s_arg_host[96], s_arg_port[32], s_arg_bind[32];

static void print_argv_line(char *const av[]) {
    printf("[+] 媒体管线 argv（不经 shell）:");
    for (int i = 0; av[i]; i++) printf(" %s", av[i]);
    printf("\n");
}

/*
 * fork+exec 启动 gst（不经 shell）。用 CLOEXEC 管道检测 exec 失败：
 * exec 成功 → 写端自动关闭 → read 返回 0；exec 失败 → 子进程写回 errno。
 */
static int media_start(const char *gst_bin, const char *host, int dst_port, int bind_port,
                       pid_t *pid_out, int *exec_err_out) {
    snprintf(s_arg_host, sizeof(s_arg_host), "host=%s", host);
    snprintf(s_arg_port, sizeof(s_arg_port), "port=%d", dst_port);
    s_arg_bind[0] = 0;
    if (bind_port > 0) snprintf(s_arg_bind, sizeof(s_arg_bind), "bind-port=%d", bind_port);
    char *av[96];
    int ai = 0;
    av[ai++] = (char *)gst_bin; av[ai++] = "-e";
    /* 源：默认 SMPTE 测试卡；MSMICE_SRC 可换成真实桌面捕获链（pipewiresrc 等） */
    static char src_env[2048];
    const char *src = getenv("MSMICE_SRC");
    if (src && src[0]) {
        snprintf(src_env, sizeof(src_env), "%s", src);
        char *save = NULL;
        for (char *tok = strtok_r(src_env, " ", &save); tok && ai < 56;
             tok = strtok_r(NULL, " ", &save))
            av[ai++] = tok;
        av[ai++] = "!";
    } else {
        av[ai++] = "videotestsrc"; av[ai++] = "is-live=true"; av[ai++] = "pattern=smpte"; av[ai++] = "!";
        av[ai++] = "videoscale"; av[ai++] = "add-borders=true"; av[ai++] = "!";
    }
    static char br_arg[32], key_arg[32];
    int bitrate = (g_res->w >= 1600) ? 8000 : 6000;
    const char *brenv = getenv("MSMICE_BITRATE");
    if (brenv && atoi(brenv) >= 500) bitrate = atoi(brenv);
    snprintf(br_arg, sizeof(br_arg), "bitrate=%d", bitrate);
    snprintf(key_arg, sizeof(key_arg), "key-int-max=%d", (g_res->fps > 0 ? g_res->fps : 30) * 2);

    const char *enc_env = getenv("MSMICE_ENC");
    int use_va = 0;
    if (enc_env && !strcmp(enc_env, "va")) {
        use_va = 1;
    } else if ((!enc_env || !enc_env[0] || !strcmp(enc_env, "auto")) &&
               (access("/dev/dri/renderD128", R_OK | W_OK) == 0 ||
                access("/dev/dri/renderD129", R_OK | W_OK) == 0) &&
               strstr(gst_bin, "gst-launch-1.0") != NULL) {
        use_va = 1;
    }

    if (use_va) {
        { char capbuf[128]; snprintf(capbuf, sizeof(capbuf),
          "video/x-raw,format=NV12,width=%d,height=%d,framerate=%d/1",
          g_res->w, g_res->h, g_res->fps); av[ai++] = strdup(capbuf); av[ai++] = "!"; }
        av[ai++] = "vapostproc"; av[ai++] = "!";
        av[ai++] = "vah264enc"; av[ai++] = br_arg; av[ai++] = "rate-control=cbr";
        av[ai++] = "b-frames=0"; av[ai++] = key_arg; av[ai++] = "aud=true"; av[ai++] = "!";
        av[ai++] = "video/x-h264,profile=high,stream-format=byte-stream,alignment=au"; av[ai++] = "!";
    } else {
        { char capbuf[128]; snprintf(capbuf, sizeof(capbuf),
          "video/x-raw,format=I420,width=%d,height=%d,framerate=%d/1",
          g_res->w, g_res->h, g_res->fps); av[ai++] = strdup(capbuf); av[ai++] = "!"; }
        av[ai++] = "x264enc"; av[ai++] = "tune=zerolatency"; av[ai++] = "speed-preset=superfast"; av[ai++] = br_arg;
        av[ai++] = key_arg; av[ai++] = "sync-lookahead=0"; av[ai++] = "rc-lookahead=0"; av[ai++] = "bframes=0"; av[ai++] = "sliced-threads=false"; av[ai++] = "cabac=true";
        av[ai++] = "dct8x8=true"; av[ai++] = "aud=true"; av[ai++] = "byte-stream=true"; av[ai++] = "option-string=slices=1"; av[ai++] = "!";
        av[ai++] = "video/x-h264,profile=high,level=(string)4.2,stream-format=byte-stream,alignment=au"; av[ai++] = "!";
    }
    av[ai++] = "h264parse"; av[ai++] = "config-interval=-1"; av[ai++] = "!";
    av[ai++] = "queue"; av[ai++] = "max-size-buffers=4"; av[ai++] = "!";
    av[ai++] = "mux.";
    av[ai++] = "mpegtsmux"; av[ai++] = "name=mux"; av[ai++] = "alignment=7"; av[ai++] = "pat-interval=4500"; av[ai++] = "pmt-interval=4500"; av[ai++] = "pcr-interval=1800"; av[ai++] = "!";
    av[ai++] = "rtpmp2tpay"; av[ai++] = "pt=33"; av[ai++] = "mtu=1328"; av[ai++] = "!";
    av[ai++] = "udpsink"; av[ai++] = s_arg_host; av[ai++] = s_arg_port;
    if (s_arg_bind[0]) av[ai++] = s_arg_bind;
    av[ai++] = "sync=false"; av[ai++] = "async=false";
    const char *aud_on = getenv("MSMICE_AUDIO");
    const char *aud_src = getenv("MSMICE_AUDIO_SRC");
    static char aud_dev_arg[256];
    if (aud_on && aud_on[0] == '1' && !strncmp(g_audio_codec, "AAC", 3) && ai + 18 < 96) {
        av[ai++] = "pulsesrc";
        if (aud_src && aud_src[0]) {
            snprintf(aud_dev_arg, sizeof(aud_dev_arg), "device=%s", aud_src);
            av[ai++] = aud_dev_arg;
        }
        av[ai++] = "do-timestamp=true"; av[ai++] = "!";
        av[ai++] = "audio/x-raw,channels=2,rate=48000"; av[ai++] = "!";
        av[ai++] = "audioconvert"; av[ai++] = "!";
        av[ai++] = "audioresample"; av[ai++] = "!";
        av[ai++] = "avenc_aac"; av[ai++] = "bitrate=192000"; av[ai++] = "!";
        av[ai++] = "aacparse"; av[ai++] = "!";
        av[ai++] = "queue"; av[ai++] = "max-size-buffers=20"; av[ai++] = "!";
        av[ai++] = "mux.";
    }
    av[ai] = NULL;
    print_argv_line(av);

    int pfd[2];
    if (pipe(pfd) != 0) { *exec_err_out = errno; return -1; }
    fcntl(pfd[1], F_SETFD, FD_CLOEXEC);
    pid_t pid = fork();
    if (pid == 0) {
        close(pfd[0]);
        execv(gst_bin, av);
        int e = errno;
        ssize_t w;
        do { w = write(pfd[1], &e, sizeof(e)); } while (w < 0 && errno == EINTR);
        _exit(127);
    }
    close(pfd[1]);
    int e = 0;
    size_t got = 0;
    char *p = (char *)&e;
    while (got < sizeof(e)) {
        ssize_t n = read(pfd[0], p + got, sizeof(e) - got);
        if (n < 0) { if (errno == EINTR) continue; break; }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(pfd[0]);
    if (got == sizeof(e)) { /* 子进程 exec 失败 */
        int st = 0;
        waitpid(pid, &st, 0);
        *exec_err_out = e;
        return -1;
    }
    *pid_out = pid;
    g_media_pid = pid;
    return 0;
}

/* SETUP 响应要公告 server_port：公告的口必须本地真实可绑定，并交给 udpsink bind-port */
static int udp_try_bind(int want) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons((uint16_t)want);
    if (bind(s, (struct sockaddr *)&a, sizeof(a)) != 0) { close(s); return -1; }
    int got = want;
    if (!got) {
        socklen_t l = sizeof(a);
        getsockname(s, (struct sockaddr *)&a, &l);
        got = ntohs(a.sin_port);
    }
    close(s); /* 先关再交给 gst 重绑（短暂竞窗，实验可接受） */
    return got;
}

static int pick_server_port(void) {
    return udp_try_bind(0);
}

static int file_executable(const char *p) { return p && p[0] && access(p, X_OK) == 0; }

/* gst-launch 定位：MSMICE_GST_BIN → 常见系统路径 → PATH */
static const char *locate_gst_launch(void) {
    const char *env = getenv("MSMICE_GST_BIN");
    if (file_executable(env)) return env;
    static const char *cands[] = {
        "/usr/bin/gst-launch-1.0",
        "/usr/local/bin/gst-launch-1.0",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++)
        if (file_executable(cands[i])) return cands[i];
    return "gst-launch-1.0";
}

/* ---- sink 请求应答 ---- */
/* 返回 0 正常继续；1 = sink 请求 TEARDOWN（已回 200） */
static int handle_request(int conn, const RtspMsg *m) {
    char out[512];
    if (m->cseq < 0) {
        printf("[!] sink 请求缺 CSeq → 400（不猜编号）\n");
        rtsp_tx(conn, "RTSP/1.0 400 Bad Request\r\nServer: MiceCast/1.0\r\n\r\n");
        return 0;
    }
    if (!strcmp(m->method, "OPTIONS")) {
        snprintf(out, sizeof(out),
                 "RTSP/1.0 200 OK\r\nServer: MiceCast/1.0\r\n"
                 "Public: org.wfa.wfd1.0, SETUP, TEARDOWN, PLAY, PAUSE, GET_PARAMETER, SET_PARAMETER\r\n"
                 "CSeq: %d\r\n\r\n", m->cseq);
    } else if (!strcmp(m->method, "GET_PARAMETER")) {
        snprintf(out, sizeof(out),
                 "RTSP/1.0 200 OK\r\nServer: MiceCast/1.0\r\n"
                 "Content-Type: text/parameters\r\nContent-Length: 0\r\nCSeq: %d\r\n\r\n", m->cseq);
    } else if (!strcmp(m->method, "SET_PARAMETER") || !strcmp(m->method, "PAUSE")) {
        snprintf(out, sizeof(out), "RTSP/1.0 200 OK\r\nServer: MiceCast/1.0\r\nCSeq: %d\r\n\r\n", m->cseq);
        if (!strcmp(m->method, "PAUSE") && g_media_pid > 0) {
            kill(g_media_pid, SIGSTOP); /* 真暂停：停发包；收到 PLAY 再 SIGCONT */
            printf("[+] sink PAUSE → 媒体进程已暂停（SIGSTOP）\n");
        }
    } else if (!strcmp(m->method, "TEARDOWN")) {
        snprintf(out, sizeof(out),
                 "RTSP/1.0 200 OK\r\nServer: MiceCast/1.0\r\nSession: %s\r\nCSeq: %d\r\n\r\n",
                 m->has_session ? m->session : WFD_SESSION_ID, m->cseq);
        rtsp_tx(conn, out);
        return 1;
    } else if (!strcmp(m->method, "PLAY") || !strcmp(m->method, "SETUP")) {
        /* 只应由对应等待阶段处理；在其它阶段到达说明状态机失步 */
        printf("[!] 阶段外 %s 请求 → 454（需现场核查）\n", m->method);
        snprintf(out, sizeof(out),
                 "RTSP/1.0 454 Session Not Found\r\nServer: MiceCast/1.0\r\nCSeq: %d\r\n\r\n", m->cseq);
    } else {
        printf("[!] 未支持的 sink 请求 %s → 501\n", m->method);
        snprintf(out, sizeof(out),
                 "RTSP/1.0 501 Not Implemented\r\nServer: MiceCast/1.0\r\nCSeq: %d\r\n\r\n", m->cseq);
    }
    rtsp_tx(conn, out);
    return 0;
}

/*
 * 等待 tag 对应的响应（按 CSeq 匹配）；沿途应答 sink 请求（M2 OPTIONS 等）。
 * 返回 0 = 拿到匹配响应（*out 填好）；-1 = 超时/IO/坏消息；-2 = sink 请求 teardown。
 * 关键约束：RTSP_RESPONSE 分支一律不回复。
 */
static int await_response(int conn, int tag_want, RtspMsg *out, char *outbuf, int outsz, long deadline) {
    for (;;) {
        RtspMsg m;
        int k = rtsp_pump(conn, &m, outbuf, outsz, deadline);
        if (k == RTSP_RESPONSE) {
            printf("--- RX ---\n%.300s\n", outbuf);
            if (m.cseq >= 0 && m.cseq == g_pend_cseq) {
                if (g_pend_tag != tag_want)
                    printf("[!] 响应 CSeq=%d 与等待的请求阶段不符（tag %d != %d）\n",
                           m.cseq, g_pend_tag, tag_want);
                pend_clear();
                *out = m;
                return 0;
            }
            printf("[~] 丢弃不匹配的响应 CSeq=%d status=%d（不回复）\n", m.cseq, m.status);
            continue;
        }
        if (k == RTSP_REQUEST) {
            printf("--- RX (sink 请求) ---\n%.300s\n", outbuf);
            if (handle_request(conn, &m) != 0) return -2;
            continue;
        }
        printf("[-] 等响应时流结束/超时 kind=%d\n", k);
        return -1;
    }
}

/* 等待 sink 的某方法请求（SETUP/PLAY）；沿途应答其它请求、按 CSeq 消化滞后响应 */
static int await_request(int conn, const char *method, RtspMsg *out, char *outbuf, int outsz, long deadline) {
    for (;;) {
        RtspMsg m;
        int k = rtsp_pump(conn, &m, outbuf, outsz, deadline);
        if (k == RTSP_REQUEST && !strcmp(m.method, method)) {
            printf("--- RX %s ---\n%.300s\n", method, outbuf);
            *out = m;
            return 0;
        }
        if (k == RTSP_REQUEST) {
            printf("--- RX (sink 请求，非 %s) ---\n%.300s\n", method, outbuf);
            if (handle_request(conn, &m) != 0) return -2;
            continue;
        }
        if (k == RTSP_RESPONSE) {
            printf("--- RX ---\n%.300s\n", outbuf);
            if (m.cseq >= 0 && m.cseq == g_pend_cseq) {
                printf("[~] 滞后响应 CSeq=%d status=%d（消化，不回复）\n", m.cseq, m.status);
                pend_clear();
            } else {
                printf("[~] 丢弃无关响应 CSeq=%d（不回复）\n", m.cseq);
            }
            continue;
        }
        printf("[-] 等 %s 时流结束/超时 kind=%d\n", method, k);
        return -1;
    }
}

typedef struct { MiceLpcmInjector *inj; MiceRtpDtls *relay; } LpcmBridge;

static int lpcm_emit_to_dtls(void *ctx, const unsigned char *rtp, int len) {
    return mice_rtp_dtls_send_one((MiceRtpDtls *)ctx, rtp, len);
}

static int lpcm_bridge_hook(void *ctx, const unsigned char *rtp, int len) {
    LpcmBridge *b = (LpcmBridge *)ctx;
    return mice_lpcm_feed_video_rtp(b->inj, rtp, len, lpcm_emit_to_dtls, b->relay);
}

/* M3 GET_PARAMETER 的 body：真机已接受的 Windows 黄金样本（原样） */
static const char GP_BODY[] =
    "wfd_client_rtp_ports\r\n"
    "wfd_display_edid\r\n"
    "wfd_connector_type\r\n"
    "wfd_uibc_capability\r\n"
    "wfd2_rotation_capability\r\n"
    "wfd2_video_formats\r\n"
    "wfd2_audio_codecs\r\n"
    "wfd2_video_stream_control\r\n"
    "wfd_content_protection\r\n"
    "wfd_idr_request_capability\r\n"
    "intel_friendly_name\r\n"
    "intel_sink_manufacturer_name\r\n"
    "intel_sink_model_name\r\n"
    "intel_sink_version\r\n"
    "intel_sink_device_URL\r\n"
    "microsoft_latency_management_capability\r\n"
    "microsoft_format_change_capability\r\n"
    "microsoft_diagnostics_capability\r\n"
    "microsoft_cursor\r\n"
    "microsoft_rtcp_capability\r\n"
    "microsoft_max_bitrate\r\n"
    "microsoft_multiscreen_projection\r\n"
    "microsoft_audio_mute\r\n"
    "microsoft_custom_video_formats\r\n"
    "microsoft_color_space_conversion\r\n";

/*
 * WFD RTSP 会话状态机。返回码：
 *   0  会话按预期收尾（sink TEARDOWN 或实验窗口自然到期，媒体已清理）
 *   2  M1 失败        3  M3 失败        4  M4 失败       5  trigger SETUP 失败
 *   6  未收到 sink SETUP（M6）           7  未收到 sink PLAY（M7）→ 不起媒体
 *   8  媒体启动失败（找不到 gst / exec 失败 / 无法绑定 server_port）
 *   9  媒体进程自行退出  10  RTSP 连接中断/坏消息
 */
int rtsp_session(int conn, const char *sink_ip_arg, SSL *media_ssl) {
    char sink_ip[64];
    snprintf(sink_ip, sizeof(sink_ip), "%s", sink_ip_arg); /* 独立存储，防地址缓冲复用覆盖 */

    rtsp_rx_len = 0;
    pend_clear();
    g_next_cseq = 2;
    g_media_pid = -1;

    char out[2048], req[2048], body[1024], in[RTSP_BUF];
    RtspMsg m;
    int dur_s = RTSP_SESSION_TOTAL_S;
    const char *durenv = getenv("MSMICE_DURATION_S");
    if (durenv && atoi(durenv) > 0) dur_s = atoi(durenv);
    long t0 = now_ms();
    long t_end = (dur_s > 0) ? (t0 + dur_s * 1000L) : (t0 + 86400L * 1000L * 7L);
    int rc;

    printf("[+] RTSP 会话开始（实验窗口 %ds）：M1→M3→M4(video-only)→trigger SETUP→等 sink SETUP/PLAY→才起媒体\n",
           dur_s);

    /* ---- M1 OPTIONS（CSeq 2，真机已接受的格式） ---- */
    snprintf(req, sizeof(req),
             "OPTIONS * RTSP/1.0\r\nRequire: org.wfa.wfd1.0\r\nCSeq: %d\r\n\r\n", g_next_cseq++);
    if (send_and_track(conn, req, PEND_M1) != 0) return 2;
    rc = await_response(conn, PEND_M1, &m, in, sizeof(in), min_ms(t_end, now_ms() + RTSP_STEP_TIMEOUT_MS));
    if (rc != 0) { printf("[-] M1 无有效响应 rc=%d\n", rc); return 2; }
    if (m.status != 200) { printf("[-] M1 status=%d → 不继续\n", m.status); return 2; }
    printf("[+] M1 OK\n");

    /* ---- M3 GET_PARAMETER（补上此前缺失的 CSeq） ---- */
    int sink_rtp = -1;
    {
        int blen = (int)strlen(GP_BODY);
        snprintf(req, sizeof(req),
                 "GET_PARAMETER rtsp://localhost/wfd1.0 RTSP/1.0\r\nCSeq: %d\r\n"
                 "Content-Type: text/parameters\r\nContent-Length: %d\r\n\r\n%s",
                 g_next_cseq++, blen, GP_BODY);
        if (send_and_track(conn, req, PEND_GP) != 0) return 3;
        rc = await_response(conn, PEND_GP, &m, in, sizeof(in), min_ms(t_end, now_ms() + RTSP_STEP_TIMEOUT_MS));
        if (rc != 0) { printf("[-] M3 无有效响应 rc=%d\n", rc); return 3; }
        if (m.status != 200) { printf("[-] M3 status=%d → 不继续\n", m.status); return 3; }
        /* sink 宣告的 RTP 口仅作参考；真实发送端口以 M6 SETUP 的 client_port 为准 */
        char *v = strstr(in, "RTP/AVP/UDP;unicast ");
        if (v) sink_rtp = atoi(v + strlen("RTP/AVP/UDP;unicast "));
        printf("[+] M3 OK（sink 宣告 RTP 口=%d，最终以 SETUP client_port 为准）\n", sink_rtp);
        {
            const char *fn = strcasestr(in, "intel_friendly_name:");
            if (fn) {
                fn += strlen("intel_friendly_name:");
                while (*fn == ' ' || *fn == '\t') fn++;
                const char *eol = strpbrk(fn, "\r\n");
                size_t fl = eol ? (size_t)(eol - fn) : strlen(fn);
                if (fl > 0 && fl < 120 && strncasecmp(fn, "none", 4) != 0) {
                    printf("EVENT:M3_NAME %.*s\n", (int)fl, fn);
                    fflush(stdout);
                }
            }
        }
        negotiate_m3_resolution(in);
        negotiate_m3_audio(in);
    }
    if (sink_rtp <= 0) sink_rtp = 1028; /* 仅用于 M4 回显 wfd_client_rtp_ports */

    /* 本机在 RTSP 连接上的地址（presentation_URL 指向 Source 自己） */
    char my_ip[64] = "?";
    {
        struct sockaddr_in la;
        socklen_t ll = sizeof(la);
        if (getsockname(conn, (struct sockaddr *)&la, &ll) == 0 && la.sin_family == AF_INET)
            inet_ntop(AF_INET, &la.sin_addr, my_ip, sizeof(my_ip)); /* 独立缓冲，不用 inet_ntoa */
    }
    printf("[+] Source 地址（presentation_URL 用）: %s\n", my_ip);

    /* ---- M4 SET_PARAMETER：无音频时 video-only（§6.4.4），开启音频且 M3 支持时带 wfd2_audio_codecs ---- */
    {
        char aud_line[128] = "";
        const char *aud_on = getenv("MSMICE_AUDIO");
        if (aud_on && aud_on[0] == '1' && g_audio_codec[0])
            snprintf(aud_line, sizeof(aud_line), "wfd2_audio_codecs: %s\r\n", g_audio_codec);
        int blen = snprintf(body, sizeof(body),
                            "wfd2_video_formats: 00 01 04 0010 %s %s 000000000000 00 0000 0000 00 00\r\n"
                            "%s"
                            "wfd_presentation_URL: rtsp://%s/wfd1.0/streamid=0 none\r\n"
                            "wfd_client_rtp_ports: RTP/AVP/UDP;unicast %d 0 mode=play\r\n"
                            "intel_overscan_comp: x=0, y=0",
                            g_res->cea, g_res->vesa, aud_line, my_ip, sink_rtp);
        snprintf(req, sizeof(req),
                 "SET_PARAMETER rtsp://localhost/wfd1.0 RTSP/1.0\r\nCSeq: %d\r\n"
                 "Content-Type: text/parameters\r\nContent-Length: %d\r\n\r\n%s",
                 g_next_cseq++, blen, body);
        printf("--- TX M4 SET_PARAMETER (%d body bytes，video-only，无 audio-codecs) ---\n%s\n", blen, body);
        if (send_and_track(conn, req, PEND_M4) != 0) return 4;
        rc = await_response(conn, PEND_M4, &m, in, sizeof(in), min_ms(t_end, now_ms() + RTSP_STEP_TIMEOUT_MS));
        if (rc != 0) { printf("[-] M4 无有效响应 rc=%d\n", rc); return 4; }
        if (m.status != 200) { printf("[-] M4 status=%d → 不继续\n", m.status); return 4; }
        printf("[+] M4 OK\n");
    }

    /* ---- M5 trigger SETUP（不 trigger PLAY：§6.4.7 M6 OK 后 sink 自己发 PLAY） ---- */
    {
        int blen = snprintf(body, sizeof(body), "wfd_trigger_method: SETUP\r\n");
        snprintf(req, sizeof(req),
                 "SET_PARAMETER rtsp://localhost/wfd1.0 RTSP/1.0\r\nCSeq: %d\r\n"
                 "Content-Type: text/parameters\r\nContent-Length: %d\r\n\r\n%s",
                 g_next_cseq++, blen, body);
        printf("--- TX M5 trigger SETUP ---\n");
        if (send_and_track(conn, req, PEND_M5) != 0) return 5;
        rc = await_response(conn, PEND_M5, &m, in, sizeof(in), min_ms(t_end, now_ms() + RTSP_STEP_TIMEOUT_MS));
        if (rc != 0) { printf("[-] trigger SETUP 无有效响应 rc=%d\n", rc); return 5; }
        if (m.status != 200) { printf("[-] trigger SETUP status=%d → 不继续\n", m.status); return 5; }
        printf("[+] M5 OK\n");
    }

    /* SETUP 响应要公告 server_port：先真实试绑定，绑不了就报错返回，不公告不用的口 */
    int srv = pick_server_port();
    if (srv <= 0) {
        printf("[-] 无法为 server_port 绑定任何 UDP 端口 → 不继续\n");
        return 8;
    }
    printf("[+] Source RTP server_port=%d-%d（已试绑定，将交给 udpsink bind-port）\n", srv, srv + 1);

    /* ---- M6：等 sink SETUP（§6.4.6），用其实际 client_port 发媒体 ---- */
    rc = await_request(conn, "SETUP", &m, in, sizeof(in), min_ms(t_end, now_ms() + RTSP_STEP_TIMEOUT_MS));
    if (rc != 0) { printf("[-] 未收到 sink SETUP（M6）rc=%d\n", rc); return 6; }
    if (m.client_port <= 0) {
        printf("[-] SETUP 缺有效 client_port → 拒绝盲猜，回 500\n");
        snprintf(out, sizeof(out),
                 "RTSP/1.0 500 Internal Server Error\r\nServer: MiceCast/1.0\r\nCSeq: %d\r\n\r\n",
                 m.cseq >= 0 ? m.cseq : 0);
        rtsp_tx(conn, out);
        return 6;
    }
    snprintf(out, sizeof(out),
             "RTSP/1.0 200 OK\r\nTransport: RTP/AVP/UDP;unicast;client_port=%d-%d;server_port=%d-%d\r\n"
             "Server: MiceCast/1.0\r\nBlocksize: 1328\r\nSession: %s;timeout=30\r\nCSeq: %d\r\n\r\n",
             m.client_port, m.client_port + 1, srv, srv + 1, WFD_SESSION_ID, m.cseq);
    rtsp_tx(conn, out);
    int media_port = m.client_port;
    printf("[+] M6 OK：sink client_port=%d（媒体真实发送目标），session=%s\n", media_port, WFD_SESSION_ID);

    /* ---- M7：等 sink PLAY；收到并 200 之后才启动媒体（§6.4.7） ---- */
    rc = await_request(conn, "PLAY", &m, in, sizeof(in), min_ms(t_end, now_ms() + RTSP_STEP_TIMEOUT_MS));
    if (rc != 0) {
        printf("[-] 未收到 sink PLAY（M7）rc=%d → 不起媒体、不假成功\n", rc);
        return 7;
    }
    snprintf(out, sizeof(out),
             "RTSP/1.0 200 OK\r\nServer: MiceCast/1.0\r\nSession: %s\r\nCSeq: %d\r\n\r\n",
             m.has_session ? m.session : WFD_SESSION_ID, m.cseq);
    rtsp_tx(conn, out);
    printf("[+] M7 PLAY 已 200：此时才允许起流\n");

    /* ---- 媒体加密中继：gst → 本机 UDP → DTLS(appdata) → sink:client_port ---- */
    MiceRtpDtls relay;
    if (!media_ssl) {
        printf("[-] 无可用 DTLS 会话：安全会话要求加密媒体，拒绝明文推流\n");
        return 8;
    }
    int relay_port_env = atoi(getenv("MSMICE_RELAY_PORT") ? getenv("MSMICE_RELAY_PORT") : "0");
    if (mice_rtp_dtls_open(&relay, media_ssl, sink_ip, media_port,
                           relay_port_env > 0 ? relay_port_env : srv) != 0) {
        printf("[-] 打开媒体加密中继失败: %s\n", strerror(errno));
        return 8;
    }
    printf("[+] 媒体加密中继就绪：本机 UDP 127.0.0.1:%d → DTLS 记录 → %s:%d（源端口 %d）\n",
           relay.input_port, sink_ip, media_port, srv);

    /* ---- 启动媒体（gst 只发到本机中继端口；exec argv，不经 shell） ---- */
    const char *external = getenv("MSMICE_EXTERNAL_MEDIA");
    pid_t mpid = -1;
    int exec_err = 0;
    if (external && external[0] == '1') {
        printf("[+] 外部媒体模式：由外部捕获进程向 127.0.0.1:%d 送流\n", relay.input_port);
        mpid = -1;
    } else if (media_start(locate_gst_launch(), "127.0.0.1", relay.input_port, 0,
                           &mpid, &exec_err) != 0) {
        printf("[-] gst 启动失败（exec: %s）\n", strerror(exec_err));
        mice_rtp_dtls_close(&relay);
        return 8;
    }
    printf("[+] MEDIA_PROCESS_STARTED pid=%d\n", (int)mpid);
    printf("EVENT:STREAMING %dx%d@%d audio=%s\n",
           g_res->w, g_res->h, g_res->fps, g_audio_codec[0] ? g_audio_codec : "none");
    fflush(stdout);

    MiceLpcmInjector lpcm;
    memset(&lpcm, 0, sizeof(lpcm));
    lpcm.pcm_fd = -1; lpcm.parec_pid = -1;
    const char *aud_on_s = getenv("MSMICE_AUDIO");
    if (aud_on_s && aud_on_s[0] == '1' && !strncmp(g_audio_codec, "LPCM", 4)) {
        const char *adev = getenv("MSMICE_AUDIO_SRC");
        if (mice_lpcm_open(&lpcm, adev) == 0) {
            printf("[+] WFD LPCM 音频注入器已启动 (device=%s)\n", (adev && adev[0]) ? adev : "default");
        } else {
            printf("[!] WFD LPCM 音频注入器启动失败: %s（继续仅视频）\n", strerror(errno));
        }
    }
    LpcmBridge lbridge = { &lpcm, &relay };

    /* ---- 媒体期：应答 sink 请求、每 ~10s keepalive、监控媒体退出与实验窗口 ---- */
    long next_ka = now_ms() + RTSP_KEEPALIVE_MS;
    int ended = 0; /* 0=窗口到期 1=sink TEARDOWN 2=媒体自行退出 3=连接中断 */
    long next_stats = now_ms() + 5000;
    int enc_rc = 0;
    while (!g_stop_requested) {
        long now0 = now_ms();
        long dl = min_ms(min_ms(t_end, next_ka), now0 + 10);
        int k = rtsp_pump_ex(conn, relay.input_fd, &m, in, sizeof(in), dl);
        long now = now_ms();

        int fwd = lpcm.enabled
            ? mice_rtp_dtls_forward_ex(&relay, lpcm_bridge_hook, &lbridge)
            : mice_rtp_dtls_forward(&relay);
        if (fwd >= 0 && lpcm.enabled) {
            if (mice_lpcm_drain_audio(&lpcm, lpcm_emit_to_dtls, &relay) < 0) fwd = -1;
        }
        if (fwd < 0) {
            printf("[-] 媒体加密转发失败: %s\n", strerror(errno));
            enc_rc = 11;
            break;
        }
        if (now >= next_stats) {
            printf("[+] 媒体统计：加密 %llu 包 / %llu 字节 → %llu 条 DTLS 记录 / %llu 线上字节 (LPCM %llu 帧)\n",
                   (unsigned long long)relay.packets, (unsigned long long)relay.plain_bytes,
                   (unsigned long long)relay.records, (unsigned long long)relay.wire_bytes,
                   (unsigned long long)lpcm.audio_frames);
            next_stats = now + 5000;
        }

        int xcode = -1, xsig = 0;
        if (media_poll_exit(&xcode, &xsig)) {
            if (xcode >= 0)
                printf("[!] 媒体进程退出 exit=%d（运行 %.1fs）→ 会话终止\n", xcode, (now - t0) / 1000.0);
            else
                printf("[!] 媒体进程被信号 %d 终止 → 会话终止\n", xsig);
            ended = 2;
            break;
        }
        if (k == RTSP_TIMEOUT) {
            if (now >= t_end) { ended = 0; break; }
            if (now >= next_ka) {
                /* 标准 WFD M16 keepalive：GET_PARAMETER 带 Session 且空 body */
                snprintf(req, sizeof(req),
                         "GET_PARAMETER rtsp://localhost/wfd1.0 RTSP/1.0\r\nCSeq: %d\r\nSession: %s\r\n\r\n",
                         g_next_cseq++, WFD_SESSION_ID);
                send_and_track(conn, req, PEND_KA);
                next_ka = now + RTSP_KEEPALIVE_MS;
            }
            continue;
        }
        if (k == RTSP_CLOSED || k == RTSP_BADMSG || k == RTSP_TOOBIG) {
            printf("[-] RTSP 连接结束/坏消息 kind=%d\n", k);
            ended = 3;
            break;
        }
        if (k == RTSP_RESPONSE) {
            printf("--- RX ---\n%.200s\n", in);
            if (m.cseq >= 0 && m.cseq == g_pend_cseq) {
                printf("[~] keepalive 响应 status=%d（CSeq %d，不回复）\n", m.status, m.cseq);
                pend_clear();
            } else {
                printf("[~] 媒体期无关响应 CSeq=%d status=%d（忽略，不回复）\n", m.cseq, m.status);
            }
            continue;
        }
        if (k == RTSP_REQUEST) {
            printf("--- RX (媒体期 sink 请求) %s CSeq=%d ---\n%.200s\n", m.method, m.cseq, in);
            if (!strcmp(m.method, "PLAY") && g_media_pid > 0) {
                /* 已在播：按 §6.4.7 回 406 in-play-state（真机 sink 对我们也如此） */
                snprintf(out, sizeof(out),
                         "RTSP/1.0 406 Not Acceptable (in-play-state)\r\nServer: MiceCast/1.0\r\n"
                         "Session: %s\r\nCSeq: %d\r\n\r\n", WFD_SESSION_ID, m.cseq);
                rtsp_tx(conn, out);
                kill(g_media_pid, SIGCONT); /* 恢复可能的 PAUSE */
                continue;
            }
            if (handle_request(conn, &m) != 0) {
                printf("[+] sink TEARDOWN —— 清理并结束\n");
                ended = 1;
                break;
            }
            continue;
        }
    }

    media_stop();
    mice_lpcm_close(&lpcm);
    printf("[+] 媒体累计：加密 %llu 包 / %llu 字节 → %llu 条 DTLS 记录 / %llu 线上字节 (LPCM %llu 帧)\n",
           (unsigned long long)relay.packets, (unsigned long long)relay.plain_bytes,
           (unsigned long long)relay.records, (unsigned long long)relay.wire_bytes,
           (unsigned long long)lpcm.audio_frames);
    mice_rtp_dtls_close(&relay);
    if (enc_rc) return enc_rc;
    if (ended == 0 || g_stop_requested) {
        /* 实验窗口自然到期或用户请求断开：按正确 presentation_URL 发 TEARDOWN 并短暂等待 200 */
        snprintf(req, sizeof(req),
                 "TEARDOWN rtsp://%s/wfd1.0/streamid=0 RTSP/1.0\r\nCSeq: %d\r\nSession: %s\r\n\r\n",
                 my_ip, g_next_cseq++, WFD_SESSION_ID);
        rtsp_tx(conn, req);
        /* 给对端最多 400ms 收完 TEARDOWN 并回 200，避免立刻 close RST 导致大屏卡死 */
        (void)rtsp_pump(conn, &m, in, sizeof(in), now_ms() + 400);
        printf("EVENT:STOPPED %s\n", g_stop_requested ? "user_disconnect" : "timeout");
        fflush(stdout);
    } else if (ended == 1) {
        printf("[+] sink TEARDOWN：媒体与连接已清理\n");
        printf("EVENT:STOPPED sink_teardown\n");
        fflush(stdout);
    } else {
        printf("EVENT:STOPPED error_%d\n", ended);
        fflush(stdout);
    }
    return (ended == 0 || ended == 1 || g_stop_requested) ? 0 : (ended == 2 ? 9 : 10);
}


int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    signal(SIGTERM, on_stop_signal);
    signal(SIGINT, on_stop_signal);
    if (argc < 2 || !argv[1][0]) {
        fprintf(stderr, "Usage: %s <sink_ip> [pin]\n", argv[0]);
        return 1;
    }
    char g_devip[64];
    snprintf(g_devip, sizeof(g_devip), "%s", argv[1]);

    SSL_CTX *ctx = SSL_CTX_new(DTLS_client_method());
    SSL_CTX_set_min_proto_version(ctx, DTLS1_2_VERSION);
    SSL_CTX_set_max_proto_version(ctx, DTLS1_2_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_options(ctx, SSL_OP_NO_QUERY_MTU);

    g_res = pick_preset(getenv("MSMICE_RES"));
    printf("[+] 分辨率预设 %s: %dx%d@%d\n", g_res->name, g_res->w, g_res->h, g_res->fps);
    const char *pin_arg = argc > 2 ? argv[2] : NULL;
    int fd = tcp_connect(g_devip);
    printf("[+] TCP connected\n");

    char hname[64] = "GNOME-MiceCast";
    gethostname(hname, sizeof(hname) - 1);
    hname[sizeof(hname) - 1] = 0;
    {
        unsigned char id_hash[32];
        SHA256((const unsigned char *)hname, strlen(hname), id_hash);
        memcpy(g_source_id, id_hash, 16);
        unsigned int sid = (unsigned int)(time(NULL) ^ ((unsigned int)getpid() << 12)) % 899999999u + 100000000u;
        snprintf(g_session_id, sizeof(g_session_id), "%u", sid);
    }
    unsigned char host_utf16[128];
    int host_utf16_len = 0;
    for (size_t i = 0; hname[i] && host_utf16_len + 2 <= (int)sizeof(host_utf16); i++) {
        host_utf16[host_utf16_len++] = (unsigned char)hname[i];
        host_utf16[host_utf16_len++] = 0;
    }
    unsigned char tlvs[1024], msg[2048];
    int t = 0;
    t += tlv_build(tlvs + t, 0x00, host_utf16, host_utf16_len);
    t += tlv_build(tlvs + t, 0x03, g_source_id, 16);
    t += tlv_build(tlvs + t, 0x05, (const unsigned char *)"\x03", 1);
    int len = mice_msg(msg, 0x04, tlvs, t);
    send_mice(fd, msg, len);

    /* --- DTLS 握手 --- */
    SSL *ssl = SSL_new(ctx);
    BIO *rbio = BIO_new(BIO_s_mem());
    BIO *wbio = BIO_new(BIO_s_mem());
    SSL_set_bio(ssl, rbio, wbio);
    SSL_set_mtu(ssl, 1400);
    SSL_connect(ssl);
    flush_dtls(ssl, wbio, fd);

    unsigned char buf[16384];
    int handshake_done = 0;
    time_t deadline = time(NULL) + 60;
    while (!handshake_done && time(NULL) < deadline) {
        int n = (int)recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) { printf("[-] closed/timeout in handshake\n"); return 2; }
        hexdump("<< RX", buf, n < 96 ? n : 96);
        feed_dtls(ssl, buf, n, rbio);
        int r = SSL_connect(ssl);
        printf("[+] SSL_connect rc=%d\n", r);
        if (r == 1) {
            printf("=== DTLS COMPLETE (%s) ===\n", SSL_get_cipher_name(ssl));
            handshake_done = 1;
        } else flush_dtls(ssl, wbio, fd);
    }
    if (!handshake_done) { printf("[-] DTLS failed\n"); return 2; }

    /* --- 获取 PIN（先于 SOURCE_READY） --- */
    char pin[32] = {0};
    if (pin_arg) {
        snprintf(pin, sizeof(pin), "%s", pin_arg);
    } else {
        const char *pin_file = getenv("MICE_PIN_FILE");
        if (!pin_file || !pin_file[0]) pin_file = "/tmp/pin.txt"; /* 缺省保持旧行为 */
        printf("[+] waiting PIN file %s\n", pin_file);
        printf("EVENT:WAIT_PIN %s\n", pin_file);
        fflush(stdout);
        int waited = 0;
        FILE *pf = NULL;
        while (!g_stop_requested && waited < 240 && !(pf = fopen(pin_file, "r"))) {
            usleep(500000);
            waited++;
        }
        if (pf && fgets(pin, sizeof(pin), pf)) pin[strcspn(pin, "\r\n")] = 0;
        if (pf) { fclose(pf); remove(pin_file); }
    }
    if (!pin[0]) { printf("[-] no PIN\n"); return 4; }
    printf("[+] PIN loaded (%d chars, not echoed)\n", (int)strlen(pin));

    /* --- PIN_CHALLENGE（加密 TLVArray，先发） --- */
    unsigned char hash[32], chal[512], enc[16384];
    {
        char data[64];
        int dlen = snprintf(data, sizeof(data), "%s", pin);
        struct sockaddr_in sa;
        socklen_t sl = sizeof(sa);
        getsockname(fd, (struct sockaddr *)&sa, &sl);
        unsigned char *ipb = (unsigned char *)&sa.sin_addr;
        printf("[+] hash IP: %d.%d.%d.%d\n", ipb[0], ipb[1], ipb[2], ipb[3]);
        memcpy(data + dlen, ipb, 4);
        dlen += 4;
        SHA256((unsigned char *)data, dlen, hash);

        int ct = 0;
        ct += tlv_build(chal + ct, 0x03, g_source_id, 16);
        ct += tlv_build(chal + ct, 0x06, hash, 32);
        int w = SSL_write(ssl, chal, ct);
        if (w != ct) { printf("[-] SSL_write %d\n", SSL_get_error(ssl, w)); return 5; }
        int enclen = BIO_read(wbio, enc, sizeof(enc));
        printf("[+] PIN_CHALLENGE: %d plaintext TLV bytes -> %d DTLS record bytes\n", ct, enclen);
        len = mice_msg(msg, 0x05, enc, enclen);
        send_mice(fd, msg, len);
    }

    /* --- 等 PIN_RESPONSE --- */
    int n = (int)recv(fd, buf, sizeof(buf), 0);
    if (n <= 0) { printf("[-] no PIN_RESPONSE (device silent)\n"); return 6; }
    hexdump("<< PIN_RESPONSE", buf, n);
    if (buf[3] != 0x06) { printf("[-] not PIN_RESPONSE (cmd=0x%02x)\n", buf[3]); return 7; }
    feed_dtls(ssl, buf, n, rbio);
    int dr = SSL_read(ssl, buf, sizeof(buf));
    printf("[+] decrypted PIN_RESPONSE payload %d bytes (ssl_err=%d)\n", dr, dr < 0 ? SSL_get_error(ssl, dr) : 0);
    if (dr > 0) hexdump("<< DECRYPTED", buf, dr);
    /* spec 2.2.6: TLV reason 0x00=accepted 0x01=wrong */
    int accepted = 0;
    for (int i = 0; i + 4 <= dr; i++) {
        if (buf[i] == 0x07 && buf[i + 1] == 0 && buf[i + 2] == 1) accepted = (buf[i + 3] == 0x00);
    }
    if (!accepted) { printf("[-] PIN rejected\nEVENT:PIN_REJECTED\n"); fflush(stdout); return 8; }
    printf("*** PIN ACCEPTED ***\nEVENT:PIN_ACCEPTED\n");
    fflush(stdout);

    /* --- SOURCE_READY（加密 TLVArray，最后发） --- */
    {
        int lsrv = socket(AF_INET, SOCK_STREAM, 0);
        int yes = 1;
        setsockopt(lsrv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        struct sockaddr_in la = {0};
        la.sin_family = AF_INET;
        la.sin_port = htons(RTSP_PORT);
        la.sin_addr.s_addr = INADDR_ANY;
        bind(lsrv, (struct sockaddr *)&la, sizeof(la));
        listen(lsrv, 2);
        printf("[+] listening on RTSP %d\n", RTSP_PORT);

        int t2 = 0;
        unsigned char sr[512];
        t2 += tlv_build(sr + t2, 0x00, host_utf16, host_utf16_len);
        unsigned char port_be[2] = {0x1c, 0x44}; /* 7236 */
        t2 += tlv_build(sr + t2, 0x02, port_be, 2);
        t2 += tlv_build(sr + t2, 0x03, g_source_id, 16);
        int w = SSL_write(ssl, sr, t2);
        if (w != t2) { printf("[-] SSL_write %d\n", SSL_get_error(ssl, w)); return 9; }
        int enclen = BIO_read(wbio, enc, sizeof(enc));
        printf("[+] SOURCE_READY: %d plaintext TLV bytes -> %d DTLS record bytes\n", t2, enclen);
        len = mice_msg(msg, 0x01, enc, enclen);
        send_mice(fd, msg, len);

        /* --- 等 sink 连入 RTSP 并跑完整 WFD 会话 --- */
        deadline = time(NULL) + 30;
        int done = 0;
        while (!done && !g_stop_requested && time(NULL) < deadline) {
            fd_set rf;
            FD_ZERO(&rf);
            FD_SET(fd, &rf);
            FD_SET(lsrv, &rf);
            struct timeval tv = {2, 0};
            int mx = (fd > lsrv ? fd : lsrv) + 1;
            if (select(mx, &rf, NULL, NULL, &tv) <= 0) continue;
            if (FD_ISSET(lsrv, &rf)) {
                struct sockaddr_in ra;
                socklen_t rl = sizeof(ra);
                int conn = accept(lsrv, (struct sockaddr *)&ra, &rl);
                char sipbuf[64] = "?";
                if (ra.sin_family == AF_INET)
                    inet_ntop(AF_INET, &ra.sin_addr, sipbuf, sizeof(sipbuf)); /* 独立缓冲 */
                printf("*** SINK CONNECTED RTSP from %s:%d ***\n", sipbuf, ntohs(ra.sin_port));
                struct timeval tv2 = {30, 0};
                setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, &tv2, sizeof(tv2));
                int rc = rtsp_session(conn, sipbuf, ssl);
                close(conn);
                if (rc == 0) done = 1;
                else printf("[-] RTSP 会话失败 rc=%d（见上方原因）\n", rc);
            }
            if (FD_ISSET(fd, &rf)) {
                int n2 = (int)recv(fd, buf, sizeof(buf), 0);
                if (n2 <= 0) { printf("[-] MICE closed\n"); break; }
                feed_dtls(ssl, buf, n2, rbio);
                int r = SSL_read(ssl, buf, sizeof(buf));
                if (r > 0) { printf("<< MICE decrypted %d bytes\n", r); hexdump("<< DECRYPTED", buf, r); }
            }
        }
        close(lsrv);
        /* 无论正常结束还是用户断开，向 TCP 7250 发送加密的 MS-MICE STOP_PROJECTION (0x02)，
         * 确保大屏立即退出投屏界面而非定格在最后一帧（MS-MICE §2.2.2）。
         */
        {
            unsigned char sp_tlv[256];
            int st = 0;
            st += tlv_build(sp_tlv + st, 0x00, host_utf16, host_utf16_len);
            st += tlv_build(sp_tlv + st, 0x03, g_source_id, 16);
            if (BIO_ctrl_pending(wbio) == 0 && SSL_write(ssl, sp_tlv, st) == st) {
                int slen = BIO_read(wbio, enc, sizeof(enc));
                if (slen > 0) {
                    len = mice_msg(msg, 0x02, enc, slen);
                    send_mice(fd, msg, len);
                    printf("[+] STOP_PROJECTION (0x02) 已发送 (%d bytes)\n", len);
                    fflush(stdout);
                    shutdown(fd, SHUT_WR);
                    usleep(200000); /* 等待对端收完并退出大屏 */
                }
            }
        }
        close(fd);
        if (done || g_stop_requested) {
            return 0;
        }
        printf("[-] 30s 内 sink 未回连 RTSP\n");
    }
    return 1;
}
