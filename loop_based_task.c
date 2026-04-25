#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <sys/file.h>
#include <bpf/bpf.h> // libbpf の API 利用のため？
#include <scx/common.h> // scx 関連．パスはおそらく scx/scheds/include/scx/
#include "scx_priority.bpf.skel.h" //eBPF スケジューラのスケルトン(BPF コードとのインタフェース)
#include <signal.h>
#include <unistd.h>
#include <x86intrin.h>
#include <time.h>

static volatile sig_atomic_t stop = 0;			   
unsigned long long *actual_normal_processing_start;
unsigned long long *actual_normal_processing_end;
unsigned long long *actual_prior_processing_start;
unsigned long long *actual_prior_processing_end;


// 0.0~3.0sまでのランダムな時間CPU処理
static unsigned long long busy_wait_random(double max_sec, unsigned long long cpu_hz, int flag, int i, int tid)
{
    volatile unsigned long long loops_per_sec = 916000000UL;
    struct timespec cpu_start, cpu_now;

    // 0.0 ~ max_sec のランダム秒を生成
    double r = (double)rand() / RAND_MAX;
    double process_sec = r * max_sec;

    volatile unsigned long long loops = (unsigned long long)(process_sec * loops_per_sec);
    unsigned long long process_cycles = (unsigned long long)(process_sec * cpu_hz);

    unsigned long long start;
    unsigned long long end;
    volatile unsigned long long cnt;
    volatile unsigned long long sum = 0;

    start = __rdtsc();
    for (cnt = 0; cnt < loops; cnt++) {
        sum++;
    }
    end = __rdtsc();
    printf("CPU処理の時間: %.9fs, 想定時間: %.9lf, 誤差: %.9lf\n", (end - start) / (double)cpu_hz, process_sec, ((end - start) / (double)cpu_hz) - process_sec);

    if (flag == 0) {
        actual_normal_processing_start[i] = start;
        actual_normal_processing_end[i] = end;
    } else {
        actual_prior_processing_start[i] = start;
        actual_prior_processing_end[i] = end;
    }


    return process_cycles;
}

// normal2prior, prior2normal: 通常区間<->優先区間の切り替わりタイミング
// expected_normal_processing_hz, expected_prior_processing_hz: 予定されていた通常/優先区間の処理時間
// actual_normal_processing_start, actual_prior_processing_start: 実際の通常/優先区間の処理開始タイミング(CPU バウンド処理直前)
// actual_normal_processing_end, actual_prior_processing_end: 実際の通常/優先区間の処理終了タイミング(CPU バウンド処理直後)

int main(int argc, char *argv[]) {
    int pid = getpid();
    int tid = syscall(SYS_gettid);
    int tids_fd = bpf_obj_get("/sys/fs/bpf/priority_tids");
    int flag0 = 0;
    int flag1 = 1;
    int repeat;
    repeat = atoi(argv[2]);
    if (repeat <= 0) {
        fprintf(stderr, "repeat must be positive\n");
        return 1;
    }
    int i = 0;
    unsigned long long *normal2prior;
    unsigned long long *prior2normal;
    unsigned long long *expected_normal_processing_hz;
    unsigned long long *expected_prior_processing_hz;
    unsigned long long start;
    const unsigned long long CPU_FREQ_HZ = 3500000000UL;

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);

    unsigned int seed = ts.tv_nsec ^ pid ^ tid;
    srand(seed);

    FILE *fp = fopen(argv[1], "w");
    if (!fp) {
        perror("fopen");
        return 1;
    }

    normal2prior = (unsigned long long*)malloc(sizeof(unsigned long long) * repeat);
    prior2normal = (unsigned long long*)malloc(sizeof(unsigned long long) * repeat);
    expected_normal_processing_hz = (unsigned long long*)malloc(sizeof(unsigned long long) * repeat);
    expected_prior_processing_hz = (unsigned long long*)malloc(sizeof(unsigned long long) * repeat);
    actual_normal_processing_start = (unsigned long long*)malloc(sizeof(unsigned long long) * repeat);
    actual_normal_processing_end = (unsigned long long*)malloc(sizeof(unsigned long long) * repeat);
    actual_prior_processing_start = (unsigned long long*)malloc(sizeof(unsigned long long) * repeat);
    actual_prior_processing_end = (unsigned long long*)malloc(sizeof(unsigned long long) * repeat);

    //printf("task: TID=%d\n", tid);
    memset(normal2prior, 0, sizeof(unsigned long long) * repeat);
    memset(prior2normal, 0, sizeof(unsigned long long) * repeat);
    memset(expected_normal_processing_hz, 0, sizeof(unsigned long long) * repeat);
    memset(expected_prior_processing_hz, 0, sizeof(unsigned long long) * repeat);
    memset(actual_normal_processing_start, 0, sizeof(unsigned long long) * repeat);
    memset(actual_normal_processing_end, 0, sizeof(unsigned long long) * repeat);
    memset(actual_prior_processing_start, 0, sizeof(unsigned long long) * repeat);
    memset(actual_prior_processing_end, 0, sizeof(unsigned long long) * repeat);

    start = __rdtsc(); // 通常区間->優先区間
    while (i < repeat) {
    	if (tids_fd >= 3){
    	     bpf_map_update_elem(tids_fd, &tid, &flag0, BPF_ANY);
    	}

	expected_normal_processing_hz[i] = busy_wait_random(3.0, CPU_FREQ_HZ, 0, i, tid);

    	normal2prior[i] = __rdtsc(); // 通常区間->優先区間

    	if (tids_fd >= 3){
    	     bpf_map_update_elem(tids_fd, &tid, &flag1, BPF_ANY);
    	}

	expected_prior_processing_hz[i] = busy_wait_random(3.0, CPU_FREQ_HZ, 1, i, tid);

    	prior2normal[i] = __rdtsc(); // 優先区間->通常区間
	i++;
    }

    fprintf(fp, "start,normal2prior,prior2normal,expected_normal_processing_hz,expected_prior_processing_hz,actual_normal_processing_start,actual_normal_processing_end,actual_prior_processing_start,actual_prior_processing_end\n");
    int j;
    for (j = 0; j < repeat; j++){
        fprintf(fp, "%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu\n", start, normal2prior[j], prior2normal[j], expected_normal_processing_hz[j], expected_prior_processing_hz[j], actual_normal_processing_start[j], actual_normal_processing_end[j], actual_prior_processing_start[j], actual_prior_processing_end[j]);
    } 

    fclose(fp);
    free(normal2prior);
    free(prior2normal);
    free(expected_normal_processing_hz);
    free(expected_prior_processing_hz);
    free(actual_normal_processing_start);
    free(actual_normal_processing_end);
    free(actual_prior_processing_start);
    free(actual_prior_processing_end);

    return 0;
}
