import os
import threading
import time

import psutil


class RessourcesSampler:

    def __init__(self, interval=0.1):
        self.interval = interval
        self.root = psutil.Process(os.getpid())
        self.cpu_s = 0.0
        self.peak_rss = 0
        self._last_cpu = {}    
        self._stop = False
        self._thread = None
        self._wall_start = 0.0

    def _tree(self):
        processes = [self.root]
        try:
            processes += self.root.children(recursive=True)
        except psutil.Error:
            pass
        return processes

    def _sample(self):
        rss_total = 0
        for process in self._tree():
            try:
                cput = process.cpu_times()
                rss_total += process.memory_info().rss
            except psutil.Error:
                continue
            total = cput.user + cput.system
            previous = self._last_cpu.get(process.pid)
            if previous is not None and total > previous:
                self.cpu_s += total - previous
            self._last_cpu[process.pid] = total
        if rss_total > self.peak_rss:
            self.peak_rss = rss_total

    def _loop(self):
        while not self._stop:
            self._sample()
            time.sleep(self.interval)

    def start(self):
        self._wall_start = time.perf_counter()
        self._sample()     
        self._stop = False
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self._stop = True
        if self._thread:
            self._thread.join(timeout=1)
        self._sample()     
        wall = time.perf_counter() - self._wall_start
        return {
            "cpu_time_s": round(self.cpu_s, 3),
            "cpu_percent": round(self.cpu_s / wall * 100, 1) if wall > 0 else 0.0,
            "peak_mem_mb": round(self.peak_rss / (1024 * 1024), 1),
        }


class Mesure:

    def __init__(self, interval=0.1):
        self.sampler = RessourcesSampler(interval)
        self.values = {}

    def __enter__(self):
        self.sampler.start()
        return self

    def __exit__(self, exc_type, exc, tb):
        self.values = self.sampler.stop()
        return False
