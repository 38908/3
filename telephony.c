#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <AudioToolbox/AudioToolbox.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include "crypt.h"

#define NBUF 3
#define RINGSIZE (BLOCK_SIZE * 64)

static int fd = -1;
static AudioQueueRef inq, outq;
static AudioQueueBufferRef inbuf[NBUF], outbuf[NBUF];
static pthread_t thread;
static int started;
static atomic_int stop, failed;
static volatile sig_atomic_t quit;
static unsigned char ring[RINGSIZE];
static atomic_size_t rd, wr;

static int crypt_aes(int encrypt, const unsigned char *key,
                     const unsigned char *iv, const unsigned char *input,
                     unsigned char *output)
{
    CCCryptorRef ctx = NULL;
    unsigned char extra[16];
    size_t written = 0, final = 0;
    CCCryptorStatus s = CCCryptorCreateWithMode(
        encrypt ? kCCEncrypt : kCCDecrypt, kCCModeCTR, kCCAlgorithmAES,
        ccNoPadding, iv, key, 32, NULL, 0, 0, kCCModeOptionCTR_BE, &ctx);

    if (s == kCCSuccess)
        s = CCCryptorUpdate(ctx, input, BLOCK_SIZE, output, BLOCK_SIZE, &written);
    if (s == kCCSuccess)
        s = CCCryptorFinal(ctx, extra, sizeof extra, &final);
    if (ctx) CCCryptorRelease(ctx);

    return s == kCCSuccess && written == BLOCK_SIZE && final == 0 ? 0 : -1;
}

static int make_mac(const unsigned char *key, const unsigned char *packet,
                    unsigned char *tag)
{
    CCHmac(kCCHmacAlgSHA256, key, 32, packet,
           IV_SIZE + SEQ_SIZE + BLOCK_SIZE, tag);
    return 0;
}

static void on_signal(int sig)
{
    (void)sig;
    quit = 1;
}

static void ring_put(const unsigned char *p, size_t n)
{
    size_t w = atomic_load(&wr), r = atomic_load(&rd);
    if (n > RINGSIZE - (w - r)) return;
    for (size_t i = 0; i < n; ++i) ring[(w + i) % RINGSIZE] = p[i];
    atomic_store_explicit(&wr, w + n, memory_order_release);
}

static void ring_get(unsigned char *p, size_t n)
{
    size_t r = atomic_load(&rd);
    size_t w = atomic_load_explicit(&wr, memory_order_acquire);
    if (n > w - r) n = w - r;
    for (size_t i = 0; i < n; ++i) p[i] = ring[(r + i) % RINGSIZE];
    atomic_store_explicit(&rd, r + n, memory_order_release);
}

static void capture(void *u, AudioQueueRef q, AudioQueueBufferRef b,
                    const AudioTimeStamp *t, UInt32 n,
                    const AudioStreamPacketDescription *d)
{
    unsigned char packet[PACKET_SIZE];
    (void)u; (void)t; (void)n; (void)d;

    if (!atomic_load(&stop) &&
        (b->mAudioDataByteSize != BLOCK_SIZE ||
         seal(key + 64, b->mAudioData, packet) ||
         send(fd, packet, sizeof packet, 0) != sizeof packet))
        atomic_store(&failed, 1);

    if (!atomic_load(&stop) && AudioQueueEnqueueBuffer(q, b, 0, NULL))
        atomic_store(&failed, 1);
}

static void playback(void *u, AudioQueueRef q, AudioQueueBufferRef b)
{
    (void)u;
    if (atomic_load(&stop)) return;

    memset(b->mAudioData, 0, b->mAudioDataBytesCapacity);
    ring_get(b->mAudioData, b->mAudioDataBytesCapacity);
    b->mAudioDataByteSize = b->mAudioDataBytesCapacity;

    if (AudioQueueEnqueueBuffer(q, b, 0, NULL))
        atomic_store(&failed, 1);
}

static void *receive_audio(void *u)
{
    struct pollfd pfd = { .fd = fd, .events = POLLIN };
    unsigned char packet[PACKET_SIZE + 1], audio[BLOCK_SIZE];
    (void)u;

    while (!atomic_load(&stop)) {
        int ready = poll(&pfd, 1, 100);
        if (ready < 0) {
            if (errno == EINTR) continue;
            atomic_store(&failed, 1);
            break;
        }
        if (!ready) continue;

        ssize_t n = recv(fd, packet, sizeof packet, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            atomic_store(&failed, 1);
            break;
        }
        if (n == PACKET_SIZE && !unseal(key, packet, (int)n, audio))
            ring_put(audio, sizeof audio);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(49321)
    };
    AudioStreamBasicDescription format = {
        .mSampleRate = 48000,
        .mFormatID = kAudioFormatLinearPCM,
        .mFormatFlags = kLinearPCMFormatFlagIsSignedInteger |
                        kLinearPCMFormatFlagIsPacked,
        .mBytesPerPacket = 2,
        .mFramesPerPacket = 1,
        .mBytesPerFrame = 2,
        .mChannelsPerFrame = 1,
        .mBitsPerChannel = 16
    };
    struct timespec now, delay = { .tv_nsec = 100000000L };
    int result = 1;

    if (argc != 2 || inet_pton(AF_INET, argv[1], &addr.sin_addr) != 1)
        return 1;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof addr))
        goto done;

    if (clock_gettime(CLOCK_REALTIME, &now)) goto done;
    transmit_sequence = (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);

    if (AudioQueueNewInput(&format, capture, NULL, NULL, NULL, 0, &inq) ||
        AudioQueueNewOutput(&format, playback, NULL, NULL, NULL, 0, &outq))
        goto done;

    for (int i = 0; i < NBUF; ++i) {
        if (AudioQueueAllocateBuffer(inq, BLOCK_SIZE, &inbuf[i]) ||
            AudioQueueEnqueueBuffer(inq, inbuf[i], 0, NULL) ||
            AudioQueueAllocateBuffer(outq, BLOCK_SIZE, &outbuf[i]))
            goto done;

        memset(outbuf[i]->mAudioData, 0, BLOCK_SIZE);
        outbuf[i]->mAudioDataByteSize = BLOCK_SIZE;
        if (AudioQueueEnqueueBuffer(outq, outbuf[i], 0, NULL))
            goto done;
    }

    if (pthread_create(&thread, NULL, receive_audio, NULL)) goto done;
    started = 1;

    if (AudioQueueStart(outq, NULL) || AudioQueueStart(inq, NULL))
        goto done;

    while (!quit && !atomic_load(&failed))
        nanosleep(&delay, NULL);

    result = atomic_load(&failed) ? 1 : 0;

done:
    atomic_store(&stop, 1);
    if (inq) AudioQueueStop(inq, true);
    if (outq) AudioQueueStop(outq, true);
    if (started) pthread_join(thread, NULL);
    if (inq) AudioQueueDispose(inq, true);
    if (outq) AudioQueueDispose(outq, true);
    if (fd >= 0) close(fd);
    return result;
}
