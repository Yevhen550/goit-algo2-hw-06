import hashlib


class BloomFilter:
    def __init__(self, size: int = 1000, num_hashes: int = 3):
        if not isinstance(size, int) or size <= 0:
            raise ValueError("Size must be a positive integer.")
        if not isinstance(num_hashes, int) or num_hashes <= 0:
            raise ValueError("Number of hashes must be a positive integer.")

        self.size = size
        self.num_hashes = num_hashes
        self.bit_array = [0] * size

    def _get_hashes(self, item: str):
        hashes = []
        for i in range(self.num_hashes):
            hash_value = int(hashlib.md5((item + str(i)).encode()).hexdigest(), 16)
            hashes.append(hash_value % self.size)
        return hashes

    def add(self, item: str):
        if not isinstance(item, str) or not item:
            return
        for hash_index in self._get_hashes(item):
            self.bit_array[hash_index] = 1

    def contains(self, item: str) -> bool:
        if not isinstance(item, str) or not item:
            return False
        return all(self.bit_array[h] == 1 for h in self._get_hashes(item))


def check_password_uniqueness(
    bloom: BloomFilter, passwords: list[str]
) -> dict[str, str]:
    results = {}
    for password in passwords:
        if not isinstance(password, str) or not password:
            results[password] = "некоректне значення"
            continue

        if bloom.contains(password):
            results[password] = "вже використаний"
        else:
            results[password] = "унікальний"
            bloom.add(password)
    return results


if __name__ == "__main__":
    bloom = BloomFilter(size=1000, num_hashes=3)

    existing_passwords = ["password123", "admin123", "qwerty123"]
    for password in existing_passwords:
        bloom.add(password)

    new_passwords_to_check = ["password123", "newpassword", "admin123", "guest"]
    results = check_password_uniqueness(bloom, new_passwords_to_check)

    for password, status in results.items():
        print(f"Пароль '{password}' — {status}.")
