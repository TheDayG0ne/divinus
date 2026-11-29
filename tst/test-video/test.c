#include "hal/uvc_hal.h"
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>

volatile char keepRunning=1, graceful;
static volatile int frames, sps, idr;
static int receive_frame(char channel, hal_vidstream *stream) {
    (void)channel;
    if (stream->count && stream->pack->naluCnt) {
        frames++;
        if (stream->pack->nalu[0].type == 7) sps++;
        if (stream->pack->nalu[0].type == 5) idr++;
    }
    return 0;
}
static void *run_video(void *arg) { (void)arg; return uvc_video_thread(); }
int main(void) {
    pthread_t thread;
    hal_vidconfig cfg={0};
    cfg.codec=HAL_VIDCODEC_H264;
    if (setenv("DIVINUS_TEST_VIDEO","1",1) || uvc_hal_init() || uvc_pipeline_create() ||
        uvc_video_create(0,&cfg) || uvc_channel_bind(0)) return 1;
    uvc_state[0].enable=1; uvc_state[0].mainLoop=1; uvc_vid_cb=receive_frame;
    if (pthread_create(&thread,NULL,run_video,NULL)) return 2;
    sleep(3); keepRunning=0; pthread_join(thread,NULL); uvc_pipeline_destroy();
    if (frames<5 || !sps || !idr) { fprintf(stderr,"frames=%d sps=%d idr=%d\n",frames,sps,idr); return 3; }
    printf("synthetic encoded NALs: %d, SPS: %d, IDR: %d\n",frames,sps,idr);
    return 0;
}
