"""Regress coherent-capture boundaries against the actual installed qemu-img."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from run_vm import copy_partition, machine_arguments


class GuestMemory(unittest.TestCase):
    def test_default_machine_and_full_file_backing(self):
        self.assertEqual(machine_arguments(), ['-machine', 'q35,accel=kvm,smm=on'])
        args = machine_arguments(6144)
        self.assertNotIn('-numa', args)
        self.assertIn('memory-backend=high', args[1])
        self.assertIn('id=high,size=6144M,mem-path=.', args[-1])

    def test_split_keeps_cpu_and_low_memory_together(self):
        args = machine_arguments(4608)
        self.assertIn('memory-backend-ram,id=low,size=1536M', args)
        self.assertIn('memory-backend-file,id=high,size=4608M,mem-path=.,share=on,prealloc=off', args)
        self.assertIn('node,nodeid=0,cpus=0-1,memdev=low', args)
        self.assertIn('node,nodeid=1,memdev=high', args)

    def test_invalid_memory_split(self):
        for size in (-128, 1, 6143, 6272):
            with self.subTest(size=size), self.assertRaises(ValueError):
                machine_arguments(size)


@unittest.skipUnless(shutil.which('qemu-img'), 'qemu-img required')
class PartitionCapture(unittest.TestCase):
    def test_middle_partition_excludes_both_neighbours(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            raw = root / 'source.raw'
            wanted = b'D' * (1024 * 1024)
            raw.write_bytes(b'A' * len(wanted) + wanted + b'Z' * len(wanted))
            disk, captured = root / 'disk.qcow2', root / 'captured.raw'
            subprocess.run(['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2',
                            str(raw), str(disk)], check=True)
            copy_partition(disk, captured, {'start': 2048, 'size': 2048})
            self.assertEqual(captured.read_bytes(), wanted)

    def test_invalid_extent_is_rejected_before_access(self):
        for partition in ({'start': 1, 'size': 2048}, {'start': 2048, 'size': 0},
                          {'start': -2048, 'size': 2048}):
            with self.subTest(partition=partition), self.assertRaises(ValueError):
                copy_partition(Path('missing'), Path('unused'), partition)


if __name__ == '__main__':
    unittest.main()
