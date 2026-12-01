##
## This file is part of the libsigrokdecode project.
##
## Copyright (C) 2012-2013 Uwe Hermann <uwe@hermann-uwe.de>
## Copyright (C) 2019 DreamSourceLab <support@dreamsourcelab.com>
## Copyright (C) 2020 Raptor Engineering, LLC <support@raptorengineering.com>
##
## This program is free software; you can redistribute it and/or modify
## it under the terms of the GNU General Public License as published by
## the Free Software Foundation; either version 2 of the License, or
## (at your option) any later version.
##
## This program is distributed in the hope that it will be useful,
## but WITHOUT ANY WARRANTY; without even the implied warranty of
## MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
## GNU General Public License for more details.
##
## You should have received a copy of the GNU General Public License
## along with this program; if not, see <http://www.gnu.org/licenses/>.
##

import sigrokdecode as srd

# ...
fields = {
    # START field (indicates start or stop of a transaction)
    'START': {
        0b0000: 'Start of cycle for a target',
        0b0001: 'Reserved',
        0b0010: 'Grant for bus master 0',
        0b0011: 'Grant for bus master 1',
        0b0100: 'Reserved',
        0b0101: 'TPM',
        0b0110: 'Reserved',
        0b0111: 'Reserved',
        0b1000: 'Reserved',
        0b1001: 'Reserved',
        0b1010: 'Reserved',
        0b1011: 'Reserved',
        0b1100: 'Reserved',
        0b1101: 'Start of cycle for a Firmware Memory Read cycle',
        0b1110: 'Start of cycle for a Firmware Memory Write cycle',
        0b1111: 'Stop/abort (end of a cycle for a target)',
    },
    # Cycle type / direction field
    # Bit 0 (LAD[0]) is unused, should always be 0.
    # Neither host nor peripheral are allowed to drive 0b11x0.
    'CT_DR': {
        0b0000: 'I/O read',
        0b0001: 'I/O read',
        0b0010: 'I/O write',
        0b0011: 'I/O write',
        0b0100: 'Memory read',
        0b0101: 'Memory read',
        0b0110: 'Memory write',
        0b0111: 'Memory write',
        0b1000: 'DMA read',
        0b1001: 'DMA read',
        0b1010: 'DMA write',
        0b1011: 'DMA write',
        0b1100: 'Reserved / not allowed',
        0b1101: 'Reserved / not allowed',
        0b1110: 'Reserved / not allowed',
        0b1111: 'Reserved / not allowed',
    },
    # Cycle type / direction field
    # False for read cycle, True for write cycle
    'CT_DR_WR': {
        0b0000: False,
        0b0001: False,
        0b0010: True,
        0b0011: True,
        0b0100: False,
        0b0101: False,
        0b0110: True,
        0b0111: True,
        0b1000: False,
        0b1001: False,
        0b1010: True,
        0b1011: True,
        0b1100: False,
        0b1101: False,
        0b1110: False,
        0b1111: False,
    },
    # SIZE field (determines how many bytes are to be transferred)
    # Bits[3:2] are reserved, must be driven to 0b00.
    # Neither host nor peripheral are allowed to drive 0b0010.
    'SIZE': {
        0b0000: '8 bits (1 byte)',
        0b0001: '16 bits (2 bytes)',
        0b0010: 'Reserved / not allowed',
        0b0011: '32 bits (4 bytes)',
    },
    # CHANNEL field (bits[2:0] contain the DMA channel number)
    'CHANNEL': {
        0b0000: '0',
        0b0001: '1',
        0b0010: '2',
        0b0011: '3',
        0b0100: '4',
        0b0101: '5',
        0b0110: '6',
        0b0111: '7',
    },
    # SYNC field (used to add wait states)
    'SYNC': {
        0b0000: 'Ready',
        0b0001: 'Reserved',
        0b0010: 'Reserved',
        0b0011: 'Reserved',
        0b0100: 'Reserved',
        0b0101: 'Short wait',
        0b0110: 'Long wait',
        0b0111: 'Reserved',
        0b1000: 'Reserved',
        0b1001: 'Ready more (DMA only)',
        0b1010: 'Error',
        0b1011: 'Reserved',
        0b1100: 'Reserved',
        0b1101: 'Reserved',
        0b1110: 'Reserved',
        0b1111: 'Reserved',
    },
}


def get_data_nibble(pin_values):
    return (pin_values[2] | pin_values[3] << 1 |
            pin_values[4] << 2 | pin_values[5] << 3)


class Decoder(srd.Decoder):
    api_version = 3
    id = 'lpc'
    name = 'LPC'
    longname = 'Low Pin Count'
    desc = 'Protocol for low-bandwidth devices on PC mainboards.'
    license = 'gplv2+'
    inputs = ['logic']
    outputs = ['lpc']
    tags = ['PC']
    options = (
        {'id': 'sample_edge', 'desc': 'Sample clock edge', 'default': 'falling',
         'values': ('falling', 'rising')},
    )
    channels = (
        {'id': 'lframe', 'name': 'LFRAME#', 'desc': 'Frame', 'idn':'dec_lpc_chan_lframe'},
        {'id': 'lclk',   'name': 'LCLK',    'desc': 'Clock', 'idn':'dec_lpc_chan_lclk'},
        {'id': 'lad0',   'name': 'LAD[0]',  'desc': 'Addr/control/data 0', 'idn':'dec_lpc_chan_lad0'},
        {'id': 'lad1',   'name': 'LAD[1]',  'desc': 'Addr/control/data 1', 'idn':'dec_lpc_chan_lad1'},
        {'id': 'lad2',   'name': 'LAD[2]',  'desc': 'Addr/control/data 2', 'idn':'dec_lpc_chan_lad2'},
        {'id': 'lad3',   'name': 'LAD[3]',  'desc': 'Addr/control/data 3', 'idn':'dec_lpc_chan_lad3'},
    )
    optional_channels = (
        {'id': 'lreset', 'name': 'LRESET#', 'desc': 'Reset', 'idn':'dec_lpc_opt_chan_lreset'},
        {'id': 'ldrq',   'name': 'LDRQ#',   'desc': 'Encoded DMA / bus master request', 'idn':'dec_lpc_opt_chan_ldrq'},
        {'id': 'serirq', 'name': 'SERIRQ',  'desc': 'Serialized IRQ', 'idn':'dec_lpc_opt_chan_serirq'},
        {'id': 'clkrun', 'name': 'CLKRUN#', 'desc': 'Clock run', 'idn':'dec_lpc_opt_chan_clkrun'},
        {'id': 'lpme',   'name': 'LPME#',   'desc': 'LPC power management event', 'idn':'dec_lpc_opt_chan_lpme'},
        {'id': 'lpcpd',  'name': 'LPCPD#',  'desc': 'Power down', 'idn':'dec_lpc_opt_chan_lpcpd'},
        {'id': 'lsmi',   'name': 'LSMI#',   'desc': 'System Management Interrupt', 'idn':'dec_lpc_opt_chan_lsmi'},
    )
    annotations = (
        ('warnings', 'Warnings'),
        ('start', 'Start'),
        ('cycle-type', 'Cycle-type/direction'),
        ('addr', 'Address'),
        ('tar1', 'Turn-around cycle 1'),
        ('sync', 'Sync'),
        ('timeout', 'Time Out'),
        ('data', 'Data'),
        ('tar2', 'Turn-around cycle 2'),
    )
    annotation_rows = (
        ('data', 'Data', (1, 2, 3, 4, 5, 6, 7, 8)),
        ('warnings', 'Warnings', (0,)),
    )


    def __init__(self):
        self.reset()

    def reset(self):
        self.state = 'IDLE'
        self.transaction = None
        self.transaction_start_sample = self.field_start_sample = 0
        self.field_nibble_count = self.field_value = 0
        self.reset_asserted = False
        self.start_pending = False
        self.pending_clock = None

    def start(self):
        self.annotation_output = self.register(srd.OUTPUT_ANN)
        self.python_output = self.register(srd.OUTPUT_PYTHON)

    def annotate(self, start_sample, end_sample, kind, text):
        self.put(start_sample, end_sample, self.annotation_output, [kind, [text]])

    def warning(self, start_sample, end_sample, text):
        self.annotate(start_sample, end_sample, 0, text)
        if self.transaction is not None:
            self.transaction['warnings'].append(text)

    def begin_transaction(self):
        self.transaction = dict(
            start=self.start_field, cycle_type='', direction='',
            address=None, data=[], status='ok', warnings=[])

    def end(self):
        if self.pending_clock is not None:
            pin_values, start_sample = self.pending_clock
            self.pending_clock = None
            self.step(pin_values[0], get_data_nibble(pin_values),
                      pin_values[6] if self.has_channel(6) else 1,
                      start_sample, self.last_samplenum)
        if self.transaction is not None:
            reason = 'Capture ended during ' + self.state
            self.transaction.update(
                reason=reason, incomplete_field=self.state,
                field_nibble_count=self.field_nibble_count,
                field_value=self.field_value)
            self.warning(self.transaction_start_sample,
                         self.last_samplenum, reason)
            self.finish(self.last_samplenum, 'incomplete')

    def finish(self, end_sample, status='ok', reason=None):
        if self.transaction is not None:
            transaction = self.transaction
            if reason is not None:
                transaction['reason'] = reason
            if status == 'ok' and transaction['warnings']:
                status = 'invalid'
            if status != 'ok' and transaction['warnings']:
                transaction.setdefault('reason', '; '.join(transaction['warnings']))
            if status in ('aborted', 'timeout'):
                transaction.update(
                    incomplete_field=self.state,
                    field_nibble_count=self.field_nibble_count,
                    field_value=self.field_value)
            transaction['status'] = status
            transaction['data'] = bytes(transaction['data'])
            self.put(self.transaction_start_sample, end_sample, self.python_output,
                     ['TRANSACTION', transaction])
        self.transaction = None
        self.state = 'IDLE'

    def field(self, state, start_sample):
        self.state = state
        self.field_start_sample = start_sample
        self.field_nibble_count = self.field_value = 0
        self.short_wait_count = self.no_response_count = 0
        self.sync_wait_value = None

    def step(self, frame_value, data_nibble, reset_value, start_sample, end_sample):
        """Consume one clock value, annotated until the next clock."""
        if reset_value == 0:
            if not self.reset_asserted:
                self.finish(end_sample, 'aborted', 'LRESET# asserted')
                self.put(start_sample, end_sample, self.python_output, ['RESET', None])
            self.reset_asserted = True
            return
        self.reset_asserted = False

        if frame_value == 0:
            if self.state != 'START':
                if self.transaction is not None:
                    self.warning(start_sample, end_sample, 'Cycle aborted by LFRAME#')
                    self.finish(end_sample, 'aborted', 'Cycle aborted by LFRAME#')
                self.transaction_start_sample = start_sample
            # The last START nibble before deassertion is authoritative.
            self.start_field = data_nibble
            if self.state != 'START':
                self.begin_transaction()
                self.field('START', start_sample)
            self.transaction['start'] = data_nibble
            self.state = 'START'
            self.start_pending = False
            self.annotate(start_sample, end_sample, 1, fields['START'][data_nibble])
            return

        if self.state == 'IDLE':
            return

        if self.state == 'START':
            if self.start_pending:
                self.annotate(self.transaction_start_sample, start_sample, 1,
                         fields['START'][self.start_field])
                self.start_pending = False
            if self.start_field in (0, 5):
                self.field('CT/DR', start_sample)
            elif self.start_field in (13, 14):
                transaction = self.transaction
                transaction['direction'] = 'write' if self.start_field == 14 else 'read'
                transaction['cycle_type'] = 'Firmware memory ' + transaction['direction']
                self.field('FW IDSEL', start_sample)
            else:
                self.finish(end_sample, 'unsupported',
                            'Unsupported START nibble: 0x%x' % self.start_field)
                return
            # This clock already carries CT/DR or IDSEL.

        transaction = self.transaction
        state = self.state

        if state == 'CT/DR':
            transaction['cycle_type'] = fields['CT_DR'][data_nibble]
            transaction['direction'] = 'write' if fields['CT_DR_WR'][data_nibble] else 'read'
            self.annotate(start_sample, end_sample, 2, 'Cycle type: ' + transaction['cycle_type'])
            if data_nibble & 1:
                self.warning(start_sample, end_sample, 'Reserved CT/DR bit is set')
            if data_nibble >= 8 or (transaction['start'] == 5 and data_nibble >= 4):
                self.warning(start_sample, end_sample,
                             'Unsupported cycle type: ' + transaction['cycle_type'])
                self.finish(end_sample, 'unsupported')
                return
            self.address_nibble_count = 4 if data_nibble < 4 else 8
            self.field('ADDR', end_sample)

        elif state == 'FW IDSEL':
            transaction['idsel'] = data_nibble
            self.annotate(start_sample, end_sample, 3, 'IDSEL: 0x%x' % data_nibble)
            self.address_nibble_count = 7
            self.field('ADDR', end_sample)

        elif state == 'ADDR':
            self.field_value = (self.field_value << 4) | data_nibble
            self.field_nibble_count += 1
            if self.field_nibble_count == self.address_nibble_count:
                transaction['address'] = self.field_value
                self.annotate(self.field_start_sample, end_sample, 3, 'Address: 0x%0*x' %
                         (self.address_nibble_count, self.field_value))
                if transaction['start'] in (13, 14):
                    self.field('FW MSIZE', end_sample)
                else:
                    self.data_size_bytes = 1
                    self.field(
                        'DATA' if transaction['direction'] == 'write' else 'TAR', end_sample)

        elif state == 'FW MSIZE':
            self.annotate(start_sample, end_sample, 3, 'MSIZE: 0x%x' % data_nibble)
            self.data_size_bytes = {0: 1, 1: 2, 2: 4, 4: 16, 7: 128}.get(data_nibble)
            if self.data_size_bytes is None:
                self.warning(start_sample, end_sample, 'Invalid firmware MSIZE: %d' % data_nibble)
                self.finish(end_sample, 'invalid')
                return
            self.field('DATA' if transaction['direction'] == 'write' else 'TAR', end_sample)

        elif state == 'DATA':
            if self.field_nibble_count % 2 == 0:
                self.field_value = data_nibble
            else:
                self.field_value |= data_nibble << 4
                transaction['data'].append(self.field_value)
            self.field_nibble_count += 1
            if self.field_nibble_count == self.data_size_bytes * 2:
                self.annotate(self.field_start_sample, end_sample, 7,
                         'DATA: 0x' + bytes(transaction['data']).hex())
                self.field('TAR' if transaction['direction'] == 'write' else 'TAR2', end_sample)

        elif state in ('TAR', 'TAR2'):
            self.annotate(start_sample, end_sample, 4 if state == 'TAR' else 8,
                     'TAR, cycle %d: %s' %
                     (self.field_nibble_count, format(data_nibble, '04b')))
            if data_nibble != 15:
                self.warning(start_sample, end_sample, '%s expected 1111, got %s' %
                             (state, format(data_nibble, '04b')))
            self.field_nibble_count += 1
            if self.field_nibble_count == 2:
                if state == 'TAR2':
                    self.finish(end_sample, transaction['status'])
                else:
                    self.field('SYNC', end_sample)

        elif state == 'SYNC':
            self.annotate(start_sample, end_sample, 5, 'SYNC, cycle %d: %s' %
                     (self.field_nibble_count, format(data_nibble, '04b')))
            self.field_nibble_count += 1
            if data_nibble in (5, 6):
                if (self.sync_wait_value is not None and
                        data_nibble != self.sync_wait_value):
                    self.warning(start_sample, end_sample,
                                 'SYNC wait type changed within transaction')
                self.sync_wait_value = data_nibble
            if data_nibble == 5:
                self.short_wait_count += 1
                self.no_response_count = 0
                if self.short_wait_count > 8:
                    self.timeout(end_sample, 'Short SYNC wait exceeded 8 clocks')
                return
            if data_nibble == 6:
                self.short_wait_count = self.no_response_count = 0
                return
            if data_nibble == 15:
                self.no_response_count += 1
                self.short_wait_count = 0
                if self.no_response_count == 3:
                    self.timeout(end_sample, 'No SYNC response for 3 clocks')
                return
            if data_nibble == 0:
                # Writes: DATA -> TAR -> SYNC -> TAR2.
                # Reads: TAR -> SYNC -> DATA -> TAR2.
                self.field(
                    'TAR2' if transaction['direction'] == 'write' else 'DATA', end_sample)
            elif data_nibble == 10:
                transaction['status'] = 'error'
                self.warning(start_sample, end_sample, 'Peripheral reported SYNC error')
                self.field(
                    'TAR2' if transaction['direction'] == 'write' else 'DATA',
                    end_sample)
            else:
                self.warning(start_sample, end_sample,
                             'Invalid SYNC value: ' + format(data_nibble, '04b'))
                self.finish(end_sample, 'invalid')

    def timeout(self, end_sample, reason):
        self.transaction['reason'] = reason
        self.warning(self.field_start_sample, end_sample, reason)
        self.annotate(self.field_start_sample, end_sample, 6, reason)
        self.finish(end_sample, 'timeout')

    def decode(self):
        has_reset_channel = self.has_channel(6)
        sample_edge = 'f' if self.options['sample_edge'] == 'falling' else 'r'
        pin_values = self.wait({1: sample_edge})
        while True:
            # Buffer one edge so annotation ends are clock boundaries.
            start_sample = self.samplenum
            self.pending_clock = (pin_values, start_sample)
            next_pin_values = self.wait({1: sample_edge})
            end_sample = self.samplenum
            self.step(pin_values[0], get_data_nibble(pin_values),
                      pin_values[6] if has_reset_channel else 1,
                      start_sample, end_sample)
            self.pending_clock = None
            pin_values = next_pin_values
            if (self.state == 'IDLE' and pin_values[0] == 1 and
                    (not has_reset_channel or pin_values[6] == 1 or self.reset_asserted)):
                wait_conditions = [{0: 'f'}]
                if has_reset_channel:
                    wait_conditions.append({6: 'e'})
                event_pin_values = self.wait(wait_conditions)
                if event_pin_values[0] == 0:
                    # Preserve START when frame assertion coincides with
                    # the selected clock edge at the capture resolution.
                    self.transaction_start_sample = self.samplenum
                    self.start_field = get_data_nibble(event_pin_values)
                    self.begin_transaction()
                    self.field('START', self.samplenum)
                    self.start_pending = True
                pin_values = self.wait({1: sample_edge})
