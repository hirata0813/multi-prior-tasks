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

static void sigint_handler(int signo)
{
    (void)signo;
    stop = 1;   /* 終了要求フラグを立てるだけ */
}


static void busy_wait_random(double max_sec, unsigned long long cpu_hz)
{
    volatile unsigned long long sum = 0;

    // 0.0 ~ max_sec のランダム秒を生成
    srand(time(NULL));
    double r = (double)rand() / RAND_MAX;
    double wait_sec = r * max_sec;

    unsigned long long wait_cycles = (unsigned long long)(wait_sec * cpu_hz);
    unsigned long long start = __rdtsc();

    while ((__rdtsc() - start) < wait_cycles) {
	sum++;
    }
}

int main(int argc, char *argv[]) {
    int pid = getpid();
    int tid = syscall(SYS_gettid);
    int tids_fd = bpf_obj_get("/sys/fs/bpf/priority_tids");
    int flag0 = 0;
    int flag1 = 1;
    unsigned long long start;
    unsigned long long end;
    const unsigned long long CPU_FREQ_HZ = 3500000000UL;

    ///* SIGINT ハンドラ登録 */
    struct sigaction sa;
    sa.sa_handler = sigint_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT, &sa, NULL);

    printf("task: PID=%d\n", pid);

    start = __rdtsc();
    while (!stop) {
    	if (tids_fd >= 3){
    	     bpf_map_update_elem(tids_fd, &tid, &flag0, BPF_ANY);
    	}

	// 0.0~3.0sまでのランダムな時間CPU処理
	busy_wait_random(3.0, CPU_FREQ_HZ);

    	end = __rdtsc();
    	printf("task(通常処理): pid = %d, elapsed = %.9f\n", pid, (end - start) / (double)CPU_FREQ_HZ);

    	if (tids_fd >= 3){
    	     bpf_map_update_elem(tids_fd, &tid, &flag1, BPF_ANY);
    	}

	// 0.0~3.0sまでのランダムな時間CPU処理
	busy_wait_random(3.0, CPU_FREQ_HZ);

    	end = __rdtsc();
    	printf("task(優先処理): pid = %d, elapsed = %.9f\n", pid, (end - start) / (double)CPU_FREQ_HZ);
    }

    return 0;
}
