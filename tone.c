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

#define RATE 44100
#define OUT_RATE 48000
#define SAMPLES (BLOCK_SIZE / 2)
#define INTERVAL 10000000L

static int fd;
static FILE *received;
static atomic_int done, failed;

static int crypt_aes(int encrypt, const unsigned char *key,
                     const unsigned char *iv, const unsigned char *in,
                     unsigned char *out)
{
    CCCryptorRef c = NULL;
    unsigned char extra[16];
    size_t n, final;
    CCCryptorStatus s = CCCryptorCreateWithMode(
        encrypt ? kCCEncrypt : kCCDecrypt, kCCModeCTR, kCCAlgorithmAES,
        ccNoPadding, iv, key, 32, NULL, 0, 0, kCCModeOptionCTR_BE, &c);

    if (s == kCCSuccess)
        s = CCCryptorUpdate(c, in, BLOCK_SIZE, out, BLOCK_SIZE, &n);
    if (s == kCCSuccess)
        s = CCCryptorFinal(c, extra, sizeof extra, &final);
    if (c) CCCryptorRelease(c);
    return s == kCCSuccess && n == BLOCK_SIZE && final == 0 ? 0 : -1;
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

static int32_t mono(const unsigned char *p, uint64_t frame)
{
    p += frame * 4;
    int32_t l = (int16_t)u16(p), r = (int16_t)u16(p + 2);
    return (l + r) / 2;
}

static int16_t sample(const unsigned char *pcm, uint64_t frames, uint64_t out)
{
    uint64_t pos = out * RATE;
    uint64_t i = pos / OUT_RATE;
    uint32_t frac = pos % OUT_RATE;
    uint64_t j = i + 1 < frames ? i + 1 : i;

    return mono(pcm, i) +
           (int64_t)(mono(pcm, j) - mono(pcm, i)) * frac / OUT_RATE;
}

static void *receive_audio(void *unused)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    unsigned char packet[PACKET_SIZE], audio[BLOCK_SIZE];
    (void)unused;

    while (poll(&p, 1, 100) >= 0) {
        if (p.revents & POLLIN) {
            ssize_t n = recv(fd, packet, sizeof packet, 0);
            if (n == PACKET_SIZE &&
                unseal(key, packet, (int)n, audio) == 0 &&
                fwrite(audio, 1, sizeof audio, received) != sizeof audio) {
                atomic_store(&failed, 1);
                break;
            }
        }
        if (atomic_load(&done)) break;
    }
    return NULL;
}

static void sleep_until(const struct timespec *t)
{
    struct timespec now, rem;

    while (clock_gettime(CLOCK_MONOTONIC, &now) == 0) {
        rem.tv_sec = t->tv_sec - now.tv_sec;
        rem.tv_nsec = t->tv_nsec - now.tv_nsec;
        if (rem.tv_nsec < 0) {
            --rem.tv_sec;
            rem.tv_nsec += 1000000000L;
        }
        if (rem.tv_sec < 0 || (!rem.tv_sec && !rem.tv_nsec)) return;
        if (nanosleep(&rem, NULL) == 0 || errno != EINTR) return;
    }
}

int main(int argc, char **argv)
{
    struct sockaddr_in server = { .sin_family = AF_INET,
                                  .sin_port = htons(49321) };
    unsigned char *wav = NULL;
    pthread_t thread;
    int thread_started = 0, result = 1;
    FILE *input = NULL;

    if (argc != 2 || inet_pton(AF_INET, argv[1], &server.sin_addr) != 1) {
        fprintf(stderr, "usage: %s SERVER_IP\n", argv[0]);
        return 2;
    }

    input = fopen("anthem.wav", "rb");
    if (!input || fseek(input, 0, SEEK_END)) goto out;
    long length = ftell(input);
    if (length < 44 || fseek(input, 0, SEEK_SET)) goto out;

    wav = malloc((size_t)length);
    if (!wav || fread(wav, 1, (size_t)length, input) != (size_t)length)
        goto out;
    fclose(input);
    input = NULL;

    if (memcmp(wav, "RIFF", 4) || memcmp(wav + 8, "WAVE", 4) ||
        memcmp(wav + 12, "fmt ", 4) || u32(wav + 16) != 16 ||
        u16(wav + 20) != 1 || u16(wav + 22) != 2 ||
        u32(wav + 24) != RATE || u16(wav + 32) != 4 ||
        u16(wav + 34) != 16 || memcmp(wav + 36, "data", 4)) {
        fprintf(stderr, "expected standard 44-byte stereo PCM WAV\n");
        goto out;
    }

    uint32_t bytes = u32(wav + 40);
    if (bytes % 4 || bytes > (uint32_t)(length - 44)) {
        fprintf(stderr, "invalid WAV data size\n");
        goto out;
    }

    const unsigned char *pcm = wav + 44;
    uint64_t frames = bytes / 4;
    uint64_t outputs = frames * OUT_RATE / RATE;

    if (!outputs || outputs % SAMPLES) {
        fprintf(stderr, "audio length must align to full packets\n");
        goto out;
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&server, sizeof server) < 0) {
        perror("socket/connect");
        goto out;
    }

    struct timespec realtime, start;
    clock_gettime(CLOCK_REALTIME, &realtime);
    transmit_sequence = (uint64_t)realtime.tv_sec * 1000000000ULL +
                        realtime.tv_nsec;

    received = fopen("openbsd-audio.raw", "wb");
    if (!received) goto out;

    if (pthread_create(&thread, NULL, receive_audio, NULL)) goto out;
    thread_started = 1;
    clock_gettime(CLOCK_MONOTONIC, &start);

    for (uint64_t block = 0; block < outputs / SAMPLES; ++block) {
        uint64_t ns = block * INTERVAL;
        struct timespec deadline = {
            .tv_sec = start.tv_sec + ns / 1000000000ULL,
            .tv_nsec = start.tv_nsec + ns % 1000000000ULL
        };
        if (deadline.tv_nsec >= 1000000000L) {
            ++deadline.tv_sec;
            deadline.tv_nsec -= 1000000000L;
        }
        sleep_until(&deadline);

        unsigned char audio[BLOCK_SIZE], packet[PACKET_SIZE];
        for (int i = 0; i < SAMPLES; ++i) {
            uint16_t s = (uint16_t)sample(pcm, frames, block * SAMPLES + i);
            audio[2 * i] = s;
            audio[2 * i + 1] = s >> 8;
        }

        if (seal(key + 64, audio, packet) ||
            send(fd, packet, sizeof packet, 0) != sizeof packet) {
            perror("send");
            goto out;
        }
    }

    result = 0;

out:
    if (thread_started) {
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
