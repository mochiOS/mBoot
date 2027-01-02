import unittest

from usb_handoff import check


class HandoffTest(unittest.TestCase):
    def setUp(self):
        self.lines = [
            '[mBoot] UEFI SecureBoot=1 SetupMode=0',
            '[mBoot] Reading Data: 512/512 bytes fetched',
            '[mBoot] Reading System: 1024/1024 bytes fetched',
            '[mBoot] System+Data BlockIO released',
            '[mBoot] boot services exited; PCI isolation',
            '[mBoot] System snapshot verified at LBA 2048 sectors 2',
            '[mBoot] USB handoff shared media=0038 root-port=0 input=0038 System+Data verified; firmware released',
            '[mBoot] PCI bus masters disabled before protected dispatch',
            '[mBoot] input device active for Driver 6',
            '[mBoot] Driver 6 reported input ready',
            '[mBoot] input page queried by Domain 6',
            '[mBoot] input device active for Driver 5',
            '[mBoot] Driver 5 reported input ready',
            '[mBoot] input page queried by Domain 5',
        ]

    def test_shared(self):
        check(self.lines, '0038', False, True)
        check(self.lines[:-3], '0038', False, False)

    def test_dedicated(self):
        self.lines[6] = self.lines[6].replace('shared media=0038', 'dedicated media=0018')
        check(self.lines[:-3], '0038', True, False)
        self.lines[6] = self.lines[6].replace('input=0038', 'input=0030')
        check(self.lines, '0038', True, True)

    def test_missing_stage_or_driver(self):
        for i in range(len(self.lines)):
            with self.subTest(index=i), self.assertRaises(ValueError):
                check(self.lines[:i] + self.lines[i+1:], '0038', False, True)

    def test_early_activation(self):
        for i in (8, 11):
            lines = self.lines.copy()
            lines.insert(3, lines.pop(i))
            with self.subTest(index=i), self.assertRaises(ValueError):
                check(lines, '0038', False, True)

    def test_independent_readiness(self):
        events = self.lines
        interleaved = [events[i] for i in (11, 8, 9, 12, 13, 10)]
        check(events[:8] + ['[mBoot] input page queried by Domain 1'] + interleaved,
              '0038', False, True)

    def test_endpoint_order_and_owner(self):
        for index in (9, 10, 12, 13):
            with self.subTest(index=index):
                early = self.lines.copy()
                early.insert(index - 1, early.pop(index))
                duplicate = self.lines.copy()
                duplicate.insert(index, self.lines[index])
                unknown = self.lines.copy()
                unknown[index] = unknown[index].replace('6', '7').replace('5', '7')
                for lines in (early, duplicate, unknown):
                    with self.assertRaises(ValueError):
                        check(lines, '0038', False, True)

    def test_partial_read_or_second_boot(self):
        with self.assertRaises(ValueError):
            check(self.lines[:4] + self.lines, '0038', False, True)
        self.lines[1] = self.lines[1].replace('512/', '511/')
        with self.assertRaises(ValueError):
            check(self.lines, '0038', False, True)

    def test_wrong_controller_or_port(self):
        with self.assertRaises(ValueError):
            check(self.lines, '0038', True, True)
        self.lines[6] = self.lines[6].replace('root-port=0', 'root-port=1')
        with self.assertRaises(ValueError):
            check(self.lines, '0038', False, True)


if __name__ == '__main__':
    unittest.main()
