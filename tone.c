#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include "crypt.h"

#define IN_RATE 44100
#define OUT_RATE 48000
#define CHANNELS 2
#define INTERVAL_NS 10000000L

static int fd = -1;
static FILE *received;
static atomic_int done, failed;

static int crypt_aes(int encrypt, const unsigned char *key,
                     const unsigned char *iv, const unsigned char *input,
                     unsigned char *output)
{
    CCCryptorRef context = NULL;
    unsigned char extra[16];
    size_t written = 0, final = 0;

    CCCryptorStatus status = CCCryptorCreateWithMode(
        encrypt ? kCCEncrypt : kCCDecrypt, kCCModeCTR, kCCAlgorithmAES,
        ccNoPadding, iv, key, 32, NULL, 0, 0, kCCModeOptionCTR_BE, &context);

    if (status != kCCSuccess) {
        if (context) CCCryptorRelease(context);
        return -1;
    }

    status = CCCryptorUpdate(context, input, BLOCK_SIZE, output,
                             BLOCK_SIZE, &written);
    if (status == kCCSuccess)
        status = CCCryptorFinal(context, extra, sizeof extra, &final);

    CCCryptorRelease(context);
    return status == kCCSuccess && written == BLOCK_SIZE && final == 0
           ? 0 : -1;
}

static int make_mac(const unsigned char *key, const unsigned char *packet,
                    unsigned char *tag)
{
    CCHmac(kCCHmacAlgSHA256, key, 32, packet,
           IV_SIZE + SEQ_SIZE + BLOCK_SIZE, tag);
    return 0;
}

static uint16_t u16(const unsigned char *p)
{
    return p[0] | (uint16_t)p[1] << 8;
}

static uint32_t u32(const unsigned char *p)
{
    return p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int wav_data(const unsigned char *w, size_t n,
                    const unsigned char **pcm, size_t *size)
{
    size_t off = 12;
    int format = 0;

    if (n < 12 || memcmp(w, "RIFF", 4) || memcmp(w + 8, "WAVE", 4))
        return -1;

    while (n - off >= 8) {
        const unsigned char *chunk = w + off;
        size_t len = u32(chunk + 4);
        off += 8;

        if (len > n - off)
            return -1;

        if (!memcmp(chunk, "fmt ", 4) && len >= 16)
            format = u16(w + off) == 1 &&
                     u16(w + off + 2) == CHANNELS &&
                     u32(w + off + 4) == IN_RATE &&
                     u16(w + off + 12) == 4 &&
                     u16(w + off + 14) == 16;

        if (!memcmp(chunk, "data", 4)) {
            *pcm = w + off;
            *size = len;
        }

        off += len;
        if (len & 1) {
            if (off == n) return -1;
            ++off;
        }
    }

    return format && *pcm && *size % 4 == 0 ? 0 : -1;
}

static int32_t mono(const unsigned char *pcm, uint64_t frame)
{
    const unsigned char *p = pcm + frame * 4;
    int32_t l = u16(p), r = u16(p + 2);

    if (l >= 32768) l -= 65536;
    if (r >= 32768) r -= 65536;
    return (l + r) / 2;
}

static int16_t sample_at(const unsigned char *pcm, uint64_t frames,
                         uint64_t out)
{
    uint64_t pos = out * IN_RATE;
    uint64_t frame = pos / OUT_RATE;
    uint32_t frac = pos % OUT_RATE;
    uint64_t next = frame + 1 < frames ? frame + 1 : frame;
    int32_t first = mono(pcm, frame);
    int32_t second = mono(pcm, next);

    return first + (int64_t)(second - first) * frac / OUT_RATE;
}

static int wait_until(const struct timespec *deadline)
{
    for (;;) {
        struct timespec now, rem;

        if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
            return -1;

        rem.tv_sec = deadline->tv_sec - now.tv_sec;
        rem.tv_nsec = deadline->tv_nsec - now.tv_nsec;
        if (rem.tv_nsec < 0) {
            --rem.tv_sec;
            rem.tv_nsec += 1000000000L;
        }

        if (rem.tv_sec < 0 || (!rem.tv_sec && !rem.tv_nsec))
            return 0;
        if (!nanosleep(&rem, NULL))
            return 0;
        if (errno != EINTR)
            return -1;
    }
}

static void *receive_audio(void *unused)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    unsigned char packet[PACKET_SIZE + 1], audio[BLOCK_SIZE];
    (void)unused;

    for (;;) {
        int ready = poll(&p, 1, 100);
        if (ready < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            atomic_store(&failed, 1);
            break;
        }
        if (!ready) {
            if (atomic_load(&done)) break;
            continue;
        }

        ssize_t n = recv(fd, packet, sizeof packet, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("recv");
            atomic_store(&failed, 1);
            break;
        }

        if (n == PACKET_SIZE && unseal(key, packet, (int)n, audio) == 0 &&
            fwrite(audio, 1, sizeof audio, received) != sizeof audio) {
            perror("write openbsd-audio.raw");
            atomic_store(&failed, 1);
            break;
        }
        if (atomic_load(&done)) break;
    }

    return NULL;
}

int main(int argc, char **argv)
{
    struct sockaddr_in server = {
        .sin_family = AF_INET,
        .sin_port = htons(49321)
    };
    unsigned char *wav = NULL;
    const unsigned char *pcm = NULL;
    size_t pcm_size = 0;
    FILE *input = NULL;
    pthread_t thread;
    struct timespec deadline;
    int started = 0, result = 1;

    if (argc != 2 || inet_pton(AF_INET, argv[1], &server.sin_addr) != 1) {
        fprintf(stderr, "usage: %s SERVER_IP\n", argv[0]);
        return 2;
    }

    input = fopen("anthem.wav", "rb");
    if (!input) { perror("anthem.wav"); goto out; }
    if (fseek(input, 0, SEEK_END)) { perror("seek"); goto out; }

    long length = ftell(input);
    if (length <= 0 || fseek(input, 0, SEEK_SET)) {
        perror("read anthem.wav");
        goto out;
    }

    wav = malloc((size_t)length);
    if (!wav) { perror("malloc"); goto out; }
    if (fread(wav, 1, (size_t)length, input) != (size_t)length) {
        fprintf(stderr, "read anthem.wav failed\n");
        goto out;
    }
    fclose(input);
    input = NULL;

    if (wav_data(wav, (size_t)length, &pcm, &pcm_size) < 0) {
        fprintf(stderr, "unsupported WAV format\n");
        goto out;
    }

    uint64_t frames = pcm_size / 4;
    uint64_t outputs = frames * OUT_RATE / IN_RATE;
    if (!frames) { fprintf(stderr, "WAV contains no audio\n"); goto out; }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&server, sizeof server) < 0) {
        perror("socket/connect");
        goto out;
    }

    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) < 0 ||
        clock_gettime(CLOCK_MONOTONIC, &deadline) < 0) {
        perror("clock_gettime");
        goto out;
    }
    transmit_sequence = (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;

    received = fopen("openbsd-audio.raw", "wb");
    if (!received) { perror("openbsd-audio.raw"); goto out; }

    int err = pthread_create(&thread, NULL, receive_audio, NULL);
    if (err) {
        fprintf(stderr, "pthread_create: %s\n", strerror(err));
        goto out;
    }
    started = 1;

    for (uint64_t out_frame = 0; out_frame < outputs;) {
        unsigned char audio[BLOCK_SIZE] = {0};
        unsigned char packet[PACKET_SIZE];

        for (int i = 0; i < BLOCK_SIZE / 2 && out_frame < outputs; ++i) {
            uint16_t s = (uint16_t)sample_at(pcm, frames, out_frame++);
            audio[2 * i] = s;
            audio[2 * i + 1] = s >> 8;
        }

        if (wait_until(&deadline) < 0) {
            perror("pacing");
            goto out;
        }
        if (seal(key + 64, audio, packet) != 0 ||
            send(fd, packet, sizeof packet, 0) != (ssize_t)sizeof packet) {
            perror("send");
            goto out;
        }

        deadline.tv_nsec += INTERVAL_NS;
        if (deadline.tv_nsec >= 1000000000L) {
            ++deadline.tv_sec;
            deadline.tv_nsec -= 1000000000L;
        }
    }

    result = 0;

out:
    if (started) {
        atomic_store(&done, 1);
        pthread_join(thread, NULL);
        if (atomic_load(&failed)) result = 1;
    }
    if (received) fclose(received);
    if (input) fclose(input);
    if (fd >= 0) close(fd);
    free(wav);
    return result;
}
