import sys
import re
import time
import math
import hashlib
from typing import Iterable, Tuple, List

LOG_PATH = None
IP_REGEX = re.compile(r"(?:\d{1,3}\.){3}\d{1,3}")


def load_ips_from_log(path: str) -> Iterable[str]:
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            m = IP_REGEX.search(line)
            if not m:
                continue
            ip = m.group(0)
            parts = ip.split(".")
            valid = True
            for p in parts:
                try:
                    pi = int(p)
                    if pi < 0 or pi > 255:
                        valid = False
                        break
                except ValueError:
                    valid = False
                    break
            if not valid:
                continue
            yield ip


class HyperLogLog:
    def __init__(self, p: int = 14):
        if p < 4 or p > 20:
            raise ValueError("p має бути в діапазоні [4, 20] (рекомендується 10..16).")
        self.p = p
        self.m = 1 << p
        self.registers = [0] * self.m

        if self.m == 16:
            self.alpha_m = 0.673
        elif self.m == 32:
            self.alpha_m = 0.697
        elif self.m == 64:
            self.alpha_m = 0.709
        else:
            self.alpha_m = 0.7213 / (1 + 1.079 / self.m)

    @staticmethod
    def _hash64(value: str) -> int:

        b = value.encode("utf-8", errors="ignore")
        h = hashlib.sha256(b).digest()

        return int.from_bytes(h[:8], "big", signed=False)

    @staticmethod
    def _rho(x: int, max_width: int) -> int:

        if x == 0:
            return max_width + 1

        return max_width - x.bit_length() + 1

    def add(self, item: str):
        h = self._hash64(item)

        idx = h >> (64 - self.p)

        w = h & ((1 << (64 - self.p)) - 1)

        rank = self._rho(w, 64 - self.p)
        if rank > self.registers[idx]:
            self.registers[idx] = rank

    def count(self) -> float:

        m = float(self.m)

        inv_sum = 0.0
        zero_registers = 0
        for v in self.registers:
            inv_sum += 2.0 ** (-v)
            if v == 0:
                zero_registers += 1
        raw_estimate = self.alpha_m * (m**2) / inv_sum

        if raw_estimate <= 2.5 * m:
            if zero_registers != 0:

                lc = m * math.log(m / zero_registers)
                return lc
            else:
                return raw_estimate

        if raw_estimate > (1 / 30.0) * (1 << 32):

            return -(1 << 32) * math.log(1 - (raw_estimate / (1 << 32)))
        return raw_estimate


def exact_count(ips: Iterable[str]) -> Tuple[int, float]:

    start = time.perf_counter()
    s = set()
    for ip in ips:
        s.add(ip)
    end = time.perf_counter()
    return len(s), end - start


def hll_count(ips: Iterable[str], p: int = 14) -> Tuple[float, float]:

    hll = HyperLogLog(p=p)
    start = time.perf_counter()
    for ip in ips:
        hll.add(ip)
    estimate = hll.count()
    end = time.perf_counter()
    return estimate, end - start


def format_table_row(name: str, exact_val, hll_val) -> str:
    return f"{name:30}{str(exact_val):>15}{str(hll_val):>15}"


def main(log_path: str):
    print(f"Зчитування IP з файлу: {log_path}")

    ips = list(load_ips_from_log(log_path))
    total_lines = len(ips)
    print(f"Зчитано валідних IP-адрес: {total_lines}")

    # Точний підрахунок
    exact_estimate, exact_time = exact_count(ips)

    # HyperLogLog
    hll_estimate, hll_time = hll_count(ips, p=14)

    # Відносна похибка
    rel_error = (
        abs(hll_estimate - exact_estimate) / exact_estimate if exact_estimate else 0.0
    )

    # Вивід у вигляді таблиці
    print("\nРезультати порівняння:")
    print(f"{'':30}{'Exact':>15}{'HyperLogLog':>15}")
    print("-" * 60)
    print(
        format_table_row("Унікальні елементи", exact_estimate, round(hll_estimate, 2))
    )
    print(
        format_table_row("Час виконання (сек.)", f"{exact_time:.4f}", f"{hll_time:.4f}")
    )
    print(format_table_row("Відносна похибка", f"{0.0:.6f}", f"{rel_error:.6f}"))
    print("-" * 60)
    print("Параметри HyperLogLog: p =", 14, " m =", 1 << 14)
    print(
        "Примітка: HLL — ймовірнісна структура. Результат може мати похибку; для кращої точності збільште p (наприклад до 16)."
    )


if __name__ == "__main__":
    path = None
    if len(sys.argv) >= 2:
        path = sys.argv[1]
    elif LOG_PATH:
        path = LOG_PATH
    else:
        print("Помилка: вкажіть шлях до лог-файлу як аргумент командного рядка.")
        print("Приклад: python compare_hll_exact.py /path/to/lms-stage-access.log")
        sys.exit(1)
    main(path)
