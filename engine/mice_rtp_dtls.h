/* Experimental MS-MICE media adapter: complete RTP datagrams in DTLS records.
 * MS-MICE 3.2.5.7 requires media encryption after a secure session; RFC 7201
 * describes whole-packet DTLS/RTP. Receiver compatibility remains unverified.
 * This uses the existing SSL object on the same thread: never fork/copy a live
 * DTLS write state, which could reuse record sequence numbers and GCM nonces.
 */
#ifndef MICE_RTP_DTLS_H
#define MICE_RTP_DTLS_H
#include <stdint.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <openssl/ssl.h>

typedef struct {
    SSL *ssl;
    int input_fd;
    int output_fd;
    int input_port;
    uint64_t packets;
    uint64_t plain_bytes;
    uint64_t records;
    uint64_t wire_bytes;
} MiceRtpDtls;

static void mice_rtp_dtls_close(MiceRtpDtls *r) {
    if (r->input_fd >= 0) close(r->input_fd);
    if (r->output_fd >= 0) close(r->output_fd);
    r->input_fd = r->output_fd = -1;
}

static int mice_rtp_dtls_open(MiceRtpDtls *r, SSL *ssl,
                              const char *host, int target_port, int source_port) {
    memset(r, 0, sizeof(*r));
    r->input_fd = r->output_fd = -1;
    r->ssl = ssl;
    if (!ssl || !SSL_is_init_finished(ssl) || target_port <= 0 || target_port > 65535 ||
        source_port < 0 || source_port > 65535) {
        errno = EINVAL;
        return -1;
    }
    /* Do not swallow control-channel records which have not been flushed. */
    if (BIO_ctrl_pending(SSL_get_wbio(ssl)) != 0) {
        errno = EBUSY;
        return -1;
    }
    r->input_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    r->output_fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (r->input_fd < 0 || r->output_fd < 0) goto fail;
    int capacity = 2 * 1024 * 1024;
    setsockopt(r->input_fd, SOL_SOCKET, SO_RCVBUF, &capacity, sizeof(capacity));
    struct sockaddr_in local = {0}, peer = {0};
    local.sin_family = peer.sin_family = AF_INET;
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(r->input_fd, (struct sockaddr *)&local, sizeof(local)) < 0) goto fail;
    socklen_t len = sizeof(local);
    if (getsockname(r->input_fd, (struct sockaddr *)&local, &len) < 0) goto fail;
    r->input_port = ntohs(local.sin_port);
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    local.sin_port = htons((uint16_t)source_port);
    if (bind(r->output_fd, (struct sockaddr *)&local, sizeof(local)) < 0) goto fail;
    peer.sin_port = htons((uint16_t)target_port);
    if (inet_pton(AF_INET, host, &peer.sin_addr) != 1) { errno = EINVAL; goto fail; }
    if (connect(r->output_fd, (struct sockaddr *)&peer, sizeof(peer)) < 0) goto fail;
    return 0;
fail: {
        int saved = errno;
        mice_rtp_dtls_close(r);
        errno = saved;
        return -1;
    }
}

static int mice_rtp_dtls_send_one(MiceRtpDtls *r, const unsigned char *packet, int n) {
    unsigned char wire[8192];
    if (n < 12 || n > 1328 || (packet[0] >> 6) != 2 || (packet[1] & 0x7f) != 33) {
        errno = EPROTO;
        return -1;
    }
    if (BIO_ctrl_pending(SSL_get_wbio(r->ssl)) != 0) { errno = EBUSY; return -1; }
    int written = SSL_write(r->ssl, packet, n);
    if (written != n) {
        fprintf(stderr, "[!] Media SSL_write failed, SSL error=%d\n",
                SSL_get_error(r->ssl, written));
        errno = EIO;
        return -1;
    }
    int got = BIO_read(SSL_get_wbio(r->ssl), wire, sizeof(wire));
    if (got <= 0) { errno = EIO; return -1; }
    int offset = 0;
    while (offset < got) {
        if (got - offset < 13 || wire[offset] != 23) { errno = EPROTO; return -1; }
        int size = 13 + ((int)wire[offset + 11] << 8) + wire[offset + 12];
        if (size > got - offset || size > 1472) { errno = EMSGSIZE; return -1; }
        ssize_t sent;
        do { sent = send(r->output_fd, wire + offset, (size_t)size, 0); }
        while (sent < 0 && errno == EINTR);
        if (sent != size) return -1;
        r->records++;
        r->wire_bytes += (uint64_t)sent;
        offset += size;
    }
    r->packets++;
    r->plain_bytes += (uint64_t)n;
    return 0;
}

/* Drain at most 512 RTP packets per wakeup so large I-frames never stall. */
static int mice_rtp_dtls_forward_ex(MiceRtpDtls *r,
                                    int (*hook)(void *ctx, const unsigned char *rtp, int len),
                                    void *hook_ctx) {
    unsigned char packet[2048];
    int forwarded = 0;
    while (forwarded < 512) {
        ssize_t n = recv(r->input_fd, packet, sizeof(packet), MSG_DONTWAIT | MSG_TRUNC);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) return forwarded;
            if (errno == EINTR) continue;
            return -1;
        }
        int rc = hook ? hook(hook_ctx, packet, (int)n)
                      : mice_rtp_dtls_send_one(r, packet, (int)n);
        if (rc < 0) return -1;
        forwarded++;
    }
    return forwarded;
}

static int mice_rtp_dtls_forward(MiceRtpDtls *r) {
    return mice_rtp_dtls_forward_ex(r, NULL, NULL);
}
#endif
