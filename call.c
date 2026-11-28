#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <AudioToolbox/AudioToolbox.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include "crypt.h"

#define RING 32
#define NBUF 3

static int fd;
static AudioQueueRef playq, recq;
static AudioQueueBufferRef playbuf[NBUF];
static unsigned char ring[RING][BLOCK_SIZE];
static _Atomic uint32_t rd, wr;

static int crypt_aes(int enc, const unsigned char *key, const unsigned char *iv,
                     const unsigned char *in, unsigned char *out)
{
    CCCryptorRef c = NULL;
    unsigned char extra[16];
    size_t n = 0, final = 0;
    CCCryptorStatus s = CCCryptorCreateWithMode(
        enc ? kCCEncrypt : kCCDecrypt, kCCModeCTR, kCCAlgorithmAES,
        ccNoPadding, iv, key, 32, NULL, 0, 0, kCCModeOptionCTR_BE, &c);

    if (s == kCCSuccess) s = CCCryptorUpdate(c, in, BLOCK_SIZE, out, BLOCK_SIZE, &n);
    if (s == kCCSuccess) s = CCCryptorFinal(c, extra, sizeof extra, &final);
    if (c) CCCryptorRelease(c);
    return s == kCCSuccess && n == BLOCK_SIZE && !final ? 0 : -1;
}

static int make_mac(const unsigned char *key, const unsigned char *packet,
                    unsigned char *tag)
{
    CCHmac(kCCHmacAlgSHA256, key, 32, packet,
          IV_SIZE + SEQ_SIZE + BLOCK_SIZE, tag);
    return 0;
}

static void output(void *ctx, AudioQueueRef q, AudioQueueBufferRef b)
{
    uint32_t r = atomic_load_explicit(&rd, memory_order_relaxed);
    (void)ctx;
    (void)q;

    if (r != atomic_load_explicit(&wr, memory_order_acquire)) {
        memcpy(b->mAudioData, ring[r % RING], BLOCK_SIZE);
        atomic_store_explicit(&rd, r + 1, memory_order_release);
    } else {
        memset(b->mAudioData, 0, BLOCK_SIZE);
    }
    b->mAudioDataByteSize = BLOCK_SIZE;
    AudioQueueEnqueueBuffer(playq, b, 0, NULL);
}

static void input(void *ctx, AudioQueueRef q, AudioQueueBufferRef b,
                  const AudioTimeStamp *time, UInt32 packets,
                  const AudioStreamPacketDescription *descriptions)
{
    static unsigned char block[BLOCK_SIZE];
    static size_t used;
    unsigned char packet[PACKET_SIZE], *p = b->mAudioData;
    size_t left = b->mAudioDataByteSize;
    (void)ctx;
    (void)time;
    (void)packets;
    (void)descriptions;

    while (left) {
        size_t n = BLOCK_SIZE - used;
        if (n > left) n = left;
        memcpy(block + used, p, n);
        used += n;
        p += n;
        left -= n;

        if (used == BLOCK_SIZE) {
            if (!seal(key + 64, block, packet)) send(fd, packet, sizeof packet, 0);
            used = 0;
        }
    }
    AudioQueueEnqueueBuffer(q, b, 0, NULL);
}

int main(int argc, char **argv)
{
    struct sockaddr_in server = {.sin_family = AF_INET, .sin_port = htons(49321)};
    struct pollfd p;
    unsigned char packet[PACKET_SIZE + 1], audio[BLOCK_SIZE] = {0};
    int probe = 1, peer = 0, playing = 0, recording = 0;

    if (argc != 2 || inet_pton(AF_INET, argv[1], &server.sin_addr) != 1) return 1;

    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now)) return 1;
    transmit_sequence = (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;

    AudioStreamBasicDescription f = {0};
    f.mSampleRate = 48000;
    f.mFormatID = kAudioFormatLinearPCM;
    f.mFormatFlags = kAudioFormatFlagIsSignedInteger | kAudioFormatFlagIsPacked |
                     kAudioFormatFlagsNativeEndian;
    f.mBytesPerPacket = f.mBytesPerFrame = 2;
    f.mFramesPerPacket = f.mChannelsPerFrame = 1;
    f.mBitsPerChannel = 16;

    if (AudioQueueNewOutput(&f, output, NULL, NULL, NULL, 0, &playq) ||
        AudioQueueNewInput(&f, input, NULL, NULL, NULL, 0, &recq)) return 1;

    for (int i = 0; i < NBUF; ++i) {
        AudioQueueBufferRef b;
        if (AudioQueueAllocateBuffer(playq, BLOCK_SIZE, &playbuf[i]) ||
            AudioQueueAllocateBuffer(recq, BLOCK_SIZE, &b)) return 1;
        AudioQueueEnqueueBuffer(recq, b, 0, NULL);
    }

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&server, sizeof server)) return 1;
    p.fd = fd;
    p.events = POLLIN;

    for (;;) {
        if (probe) {
            if (seal(key + 64, audio, packet) ||
                send(fd, packet, PACKET_SIZE, 0) != PACKET_SIZE) break;
            probe = 0;
        }

        int ready = poll(&p, 1, 10);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (!ready) {
            if (!peer) probe = 1;
            continue;
        }
        if (!(p.revents & POLLIN)) continue;

        ssize_t n = recv(fd, packet, sizeof packet, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n != PACKET_SIZE || unseal(key, packet, (int)n, audio)) continue;

        peer = 1;
        uint32_t w = atomic_load_explicit(&wr, memory_order_relaxed);
        uint32_t r = atomic_load_explicit(&rd, memory_order_acquire);
        if (w - r < RING) {
            memcpy(ring[w % RING], audio, BLOCK_SIZE);
            atomic_store_explicit(&wr, w + 1, memory_order_release);
        }

        if (!recording) {
            AudioQueueStart(recq, NULL);
            recording = 1;
        }
        if (!playing && w + 1 - r >= 6) {
            for (int i = 0; i < NBUF; ++i)
                output(NULL, playq, playbuf[i]);
            AudioQueueStart(playq, NULL);
            playing = 1;
        }
    }

    close(fd);
    return 1;
}
