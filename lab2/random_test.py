import numpy as np
import matplotlib.pyplot as plt
from Crypto import Random


def generate_randomness_bitmap(width: int, height: int, filename: str):
    total_bytes = width * height
    print(f"Генерація растрового зображення {width}x{height} ({total_bytes} байт) з PyCryptodome CSPRNG...")

    try:
        random_data_bytes = Random.get_random_bytes(total_bytes)
        random_array = np.frombuffer(random_data_bytes, dtype=np.uint8)
        image_matrix = random_array.reshape((height, width))

        plt.figure(figsize=(width / 120, height / 120), dpi=120)
        plt.imshow(image_matrix, cmap='gray', interpolation='nearest')
        plt.axis('off')

        plt.savefig(filename, bbox_inches='tight', pad_inches=0)
        print(f"Файл успішно збережено: {filename}")

    except Exception as e:
        print(e)


if __name__ == "__main__":
    OUTPUT_FILENAME = "random_image.png"
    generate_randomness_bitmap(1024, 1024, OUTPUT_FILENAME)
