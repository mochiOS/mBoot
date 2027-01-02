"""複数の機器とキューを含む AMD-Vi 記録の照合試験。"""

import unittest

from interrupt_routes import check_nvme


def delivery(device, index, vector):
    return [
        f'amdvi_ir_remap_msi_req addr 0xfee00000 data {index:#x} devid {device:#x}',
        f'amdvi_ir_remap_msi (addr 0xfee00000, data {index:#x}) -> (addr 0xfee00000, data {vector:#x})',
    ]


class NvmeRoutes(unittest.TestCase):
    def setUp(self):
        self.first = delivery(0x18, 0, 0x50) + delivery(0x18, 1, 0x4051)
        self.second = delivery(0x28, 0, 0x4052) + delivery(0x28, 1, 0x53)

    def test_each_completion_is_counted_once(self):
        lines = self.first + self.second + self.first[2:]
        counts = check_nvme(lines, 0x18, True)
        self.assertEqual(counts, {(0x18, 0): 1, (0x18, 1): 2, (0x28, 0): 1, (0x28, 1): 1})

    def test_swapped_results_cannot_satisfy_both_devices(self):
        lines = self.first[:3] + self.second[3:] + self.second[:3] + self.first[3:]
        with self.assertRaisesRegex(ValueError, 'wrong interrupt destination'):
            check_nvme(lines, 0x18, True)

    def test_one_wrong_delivery_invalidates_the_run(self):
        for invalid in (delivery(0x18, 1, 0x50), delivery(0x28, 0, 0x50),
                        delivery(0x30, 1, 0x51), delivery(0x18, 2, 0x52),
                        self.first[:1], self.second[1:2]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                check_nvme(self.first + self.second + invalid, 0x18, True)

    def test_missing_device_or_queue_is_not_a_success(self):
        with self.assertRaises(ValueError):
            check_nvme(self.first + self.second[:2], 0x18, True)
        with self.assertRaises(ValueError):
            check_nvme(self.first[2:] + self.second, 0x18, True)
        with self.assertRaises(ValueError):
            check_nvme(self.first + self.second, 0x18, False)


if __name__ == '__main__':
    unittest.main()
