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
#define MAX_SAMPLES 1000
unsigned long long *actual_normal_processing_start;
unsigned long long *actual_normal_processing_end;
unsigned long long *actual_prior_processing_start;
unsigned long long *actual_prior_processing_end;


static void sigint_handler(int signo)
{
    (void)signo;
    stop = 1;   /* 終了要求フラグを立てるだけ */
}


// 0.0~3.0sまでのランダムな時間CPU処理
static unsigned long long busy_wait_random(double max_sec, unsigned long long cpu_hz, int flag, int i, int tid)
{
    volatile unsigned long long sum = 0;
    struct timespec cpu_start, cpu_now;

    // 0.0 ~ max_sec のランダム秒を生成
    double r = (double)rand() / RAND_MAX;
    double wait_sec = r * max_sec;
    wait_sec = 3.0;
    unsigned long long start;
    unsigned long long end;
    double elapsed;
    volatile long cnt;
    int loop = 0;

    // 計測用配列
    unsigned long long tsc_before[MAX_SAMPLES];
    unsigned long long tsc_after[MAX_SAMPLES];
    double time_before[MAX_SAMPLES];
    double time_after[MAX_SAMPLES];
    int idx = 0;
    memset(tsc_before, 0, sizeof(unsigned long long) * MAX_SAMPLES);
    memset(tsc_after, 0, sizeof(unsigned long long) * MAX_SAMPLES);
    memset(time_before, 0, sizeof(double) * MAX_SAMPLES);
    memset(time_after, 0, sizeof(double) * MAX_SAMPLES);

    unsigned long long wait_cycles = (unsigned long long)(wait_sec * cpu_hz);
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu_start);
    start = __rdtsc();
    //int array[8] = {0};

    while (1) {
        // 残り時間の更新
        //loop++;

        if (idx < MAX_SAMPLES) {
            clock_gettime(CLOCK_THREAD_CPUTIME_ID, &cpu_now);
            elapsed =
                (cpu_now.tv_sec - cpu_start.tv_sec) +
                (cpu_now.tv_nsec - cpu_start.tv_nsec) / 1000000000.0;
            // ここで tsc を取り，1ループにかかった時間をrdtsc基準で見る
            time_before[idx] = elapsed;
            tsc_before[idx] = __rdtsc();
        }

        // ここで clock_gettime を取り，1ループにかかった時間をclock_gettime基準で見る

        double remain = wait_sec - elapsed;
        //printf("remain(s)=%lf\n", remain);

        if (remain <= 0.0) {
            end = __rdtsc();
            //printf("clock_gettimeの回数=%d\n", loop);
            //printf("各段階の実行回数:\n");
            //printf(">1s        : %d\n", array[0]);
            //printf(">100ms     : %d\n", array[1]);
            //printf(">10ms      : %d\n", array[2]);
            //printf(">1ms       : %d\n", array[3]);
            //printf(">100us     : %d\n", array[4]);
            //printf(">10us      : %d\n", array[5]);
            //printf(">1us       : %d\n", array[6]);
            //printf("<=1us      : %d\n", array[7]);
            break;
        }

        // 残りが十分あるときは重めのCPU処理
        // 560000000回のインクリメント=大体1s

        if (remain > 1.0) {
            for (cnt = 0; cnt < 560000000; cnt++) {
                sum++;
            }
        } else if (remain > 0.1) {
            for (cnt = 0; cnt < 56000000; cnt++) {
                sum++;
            }
        } else if (remain > 0.01) {
            for (cnt = 0; cnt < 5600000; cnt++) {
                sum++;
            }
        } else if (remain > 0.001) {
            for (cnt = 0; cnt < 560000; cnt++) {
                sum++;
            }
        } else if (remain > 0.0001) {
            for (cnt = 0; cnt < 56000; cnt++) {
                sum++;
            }
        } else if (remain > 0.00001) {
            for (cnt = 0; cnt < 5600; cnt++) {
                sum++;
            }
        } else if (remain > 0.000001) {
            for (cnt = 0; cnt < 560; cnt++) {
                sum++;
            }
        } else {
            // 残りが少ないときは軽めの処理
            sum++;
        }
        // ここで clock_gettime を取り，1ループにかかった時間をclock_gettime基準で見る

        if (idx < MAX_SAMPLES) {
            // ここで tsc を取り，1ループにかかった時間をrdtsc基準で見る

            struct timespec ts;
            clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts);
            time_after[idx] =
                (ts.tv_sec - cpu_start.tv_sec) +
                (ts.tv_nsec - cpu_start.tv_nsec) / 1000000000.0;

            tsc_after[idx] = __rdtsc();
            idx++;
        }
    }

    if (flag == 0) {
        actual_normal_processing_start[i] = start;
        actual_normal_processing_end[i] = end;
    } else {
        actual_prior_processing_start[i] = start;
        actual_prior_processing_end[i] = end;
    }

    //start = __rdtsc();
    //for (cnt = 0; cnt < 560000000; cnt++) {
    //    sum++;
    //}
    //end = __rdtsc();
    //printf("ループ秒数: %.9fs \n", (end - start) / (double)cpu_hz);

    for (int j = 0; j < idx; j++) {
        //printf("iter=%d, ループ1週(s)=%lf\n", j, (tsc_after[j] - tsc_before[j]) / (double)cpu_hz);
        printf("clock_gettime基準=%.9lf, rdtsc基準=%.9lf\n", (time_after[j] - time_before[j]), (tsc_after[j] - tsc_before[j]) / (double)cpu_hz);
    }
    printf("\n");

    return wait_cycles;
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

    ///* SIGINT ハンドラ登録 */
    struct sigaction sa;
    sa.sa_handler = sigint_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);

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

