from pathlib import Path
import sys
import os

anchors = {
    'PowerControl': (
        'PowerControl'.encode('utf-16le'),
        15
    ),
    'RuntimeBBCheckPolicy': (
        'RuntimeBBCheckPolicy'.encode('utf-16le'),
        15
    ),
    'UniqueIDEKPubCRC': (
        'UniqueIDEKPubCRC'.encode('utf-16le'),
        15
    ),
    'HpCommonSetup': (
        'HpCommonSetup'.encode('utf-16le'),
        30
    ),
    'CommonBuiltinDeviceConfigFlags': (
        'CommonBuiltinDeviceConfigFlags'.encode('utf-16le'),
        15
    )
}

TARGET_BYTES = bytes.fromhex('AA 55 3F')
REPLACEMENT_BYTES = bytes.fromhex('AA 55 3C')

hex_patches = [
    (
        bytes.fromhex(
            '48 00 70 00 4D 00 70 00 6D 00 '
            '00 00 00 00 00 00 00 00 00 00 AA 55 3F'
        ),
        bytes.fromhex(
            '48 00 70 00 4D 00 70 00 6D 00 '
            '00 00 00 23 01 00 02 00 00 00 AA 55 3F'
        )
    )
]

def patch_after_anchor(
    data: bytearray,
    anchor: bytes,
    max_distance: int,
    name: str
) -> int:

    count = 0
    start = 0

    while True:
        anchor_index = data.find(anchor, start)

        if anchor_index == -1:
            break

        search_start = anchor_index + len(anchor)
        search_end = min(search_start + max_distance, len(data))

        target_index = data.find(
            TARGET_BYTES,
            search_start,
            search_end
        )

        if target_index != -1:
            print(
                f'[+] {name}: patching at offset '
                f'{hex(target_index)}'
            )

            data[
                target_index:
                target_index + len(TARGET_BYTES)
            ] = REPLACEMENT_BYTES

            count += 1

        start = search_start

    return count


def apply_hex_patches(data: bytearray) -> int:
    count = 0

    for original, replacement in hex_patches:
        idx = 0

        while True:
            idx = data.find(original, idx)

            if idx == -1:
                break

            print(f'[+] Hex patch: replacing at offset {hex(idx)}')

            data[idx:idx + len(original)] = replacement

            count += 1
            idx += len(replacement)

    return count


def unlock_file(
    lock_file_path: str,
    output_file_path: str = None
):

    data = bytearray(Path(lock_file_path).read_bytes())

    total_patches = 0

    for name, (anchor_bytes, max_dist) in anchors.items():
        total_patches += patch_after_anchor(
            data,
            anchor_bytes,
            max_dist,
            name
        )

    total_patches += apply_hex_patches(data)

    if total_patches == 0:
        print('\n[!] No patches were applied.')
    else:
        print(f'\n[+] Total patches applied: {total_patches}')

    if output_file_path is None:
        base, ext = os.path.splitext(lock_file_path)
        output_file_path = f'{base}_UNLOCKED{ext}'

    Path(output_file_path).write_bytes(data)

    print(f'[+] Unlocked file saved to: {output_file_path}')


if __name__ == '__main__':

    if len(sys.argv) < 2:
        print(
            'Usage: python unlock_patch.py '
            '<locked_file> [output_file]'
        )
        sys.exit(1)

    input_file = sys.argv[1]

    output_file = (
        sys.argv[2]
        if len(sys.argv) > 2
        else None
    )

    unlock_file(input_file, output_file)