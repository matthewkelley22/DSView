# SPDX-License-Identifier: GPL-2.0-or-later
# Adapted from improvements/tpm_lpc_post.py.
"""TPM 2.0 FIFO decoder. See README.md for the LPC packet contract."""

import hashlib

import sigrokdecode as srd

from .fifo import BurstTracker, empty_burst_counts
from .packet import (
    decode_response_code,
    extract_bitlocker_vmk,
    extract_unseal,
    parse_packet,
    recovery_header_problem,
)

COMMAND_NAMES = {
    0x120: 'TPM2_EvictControl',
    0x121: 'TPM2_HierarchyControl',
    0x126: 'TPM2_Clear',
    0x129: 'TPM2_HierarchyChangeAuth',
    0x12a: 'TPM2_NV_DefineSpace',
    0x131: 'TPM2_CreatePrimary',
    0x137: 'TPM2_NV_Write',
    0x13e: 'TPM2_SequenceComplete',
    0x143: 'TPM2_SelfTest',
    0x144: 'TPM2_Startup',
    0x145: 'TPM2_Shutdown',
    0x14e: 'TPM2_NV_Read',
    0x153: 'TPM2_Create',
    0x157: 'TPM2_Load',
    0x15b: 'TPM2_HMAC_Start',
    0x15c: 'TPM2_SequenceUpdate',
    0x15e: 'TPM2_Unseal',
    0x161: 'TPM2_ContextLoad',
    0x162: 'TPM2_ContextSave',
    0x165: 'TPM2_FlushContext',
    0x169: 'TPM2_NV_ReadPublic',
    0x16b: 'TPM2_PolicyAuthValue',
    0x173: 'TPM2_ReadPublic',
    0x176: 'TPM2_StartAuthSession',
    0x178: 'TPM2_ECC_Parameters',
    0x17a: 'TPM2_GetCapability',
    0x17b: 'TPM2_GetRandom',
    0x17e: 'TPM2_PCR_Read',
    0x17f: 'TPM2_PolicyPCR',
    0x181: 'TPM2_ReadClock',
    0x182: 'TPM2_PCR_Extend',
    0x185: 'TPM2_EventSequenceComplete',
    0x186: 'TPM2_HashSequenceStart',
}
# FIFO register map: TCG PTP 1.04 r37 section 6.5.2.1; see validation record.
REGISTERS = (
    (0x000, 0x000, 'TPM_ACCESS'),
    (0x008, 0x00b, 'TPM_INT_ENABLE'),
    (0x00c, 0x00c, 'TPM_INT_VECTOR'),
    (0x010, 0x013, 'TPM_INT_STATUS'),
    (0x014, 0x017, 'TPM_INTF_CAPABILITY'),
    (0x018, 0x01b, 'TPM_STS'),
    (0x024, 0x027, 'TPM_DATA_FIFO'),
    (0x030, 0x033, 'TPM_INTERFACE_ID'),
    (0x080, 0x083, 'TPM_XDATA_FIFO'),
    (0xf00, 0xf03, 'TPM_DID_VID'),
    (0xf04, 0xf04, 'TPM_RID'),
)


class Decoder(srd.Decoder):
    api_version = 3
    id = 'tpm_lpc'
    name = 'LPC TPM'
    longname = 'TPM 2.0 over LPC'
    desc = 'TPM FIFO commands and responses over LPC.'
    license = 'gplv2+'
    inputs = ['lpc']
    outputs = ['tpm']
    tags = ['IC', 'PC']
    options = (
        {'id': 'legacy_io', 'desc': 'Also decode ordinary I/O cycles',
         'default': 'no', 'values': ('no', 'yes')},
        {'id': 'base', 'desc': 'I/O address base (legacy I/O only)',
         'default': 0},
        {'id': 'max_packet_size', 'desc': 'Maximum TPM packet size',
         'default': 65536},
    )
    annotations = (
        ('register', 'Register access'),
        ('command', 'TPM command'),
        ('response', 'TPM response'),
        ('warning', 'Warning'),
        ('packet-data', 'Packet bytes'),
        ('bitlocker-vmk', 'Unseal value and type'),
    )
    annotation_rows = (
        ('registers', 'Registers', (0,)),
        ('commands', 'Commands', (1,)),
        ('responses', 'Responses', (2,)),
        ('warnings', 'Warnings', (3,)),
        ('packet-data', 'Packet bytes', (4,)),
        ('bitlocker-vmk', 'Volume Master Key (VMK)', (5,)),
    )

    def __init__(self):
        self.reset()

    def reset(self):
        self.localities = {}
        self.active_locality = None
        self.object_handles = {}
        self.created_object_blobs = {}
        self.saved_object_contexts = {}

    def start(self):
        self.annotation_output = self.register(srd.OUTPUT_ANN)
        self.python_output = self.register(srd.OUTPUT_PYTHON)
        self.maximum_packet_size = self.options['max_packet_size']
        if not 10 <= self.maximum_packet_size <= 1048576:
            raise ValueError(
                'max_packet_size must be between 10 and 1048576 bytes')

    def annotate(self, start_sample, end_sample, kind, text):
        self.put(start_sample, end_sample, self.annotation_output, [kind, [text]])

    def annotate_unseal_value(self, unseal, packet_buffer, tag):
        # Skip the TPM header, optional parameterSize, and TPM2B length.
        data_offset = 16 if tag == 0x8002 else 12
        if unseal['status'] == 'plaintext':
            unseal['object_provenance'] = self.object_handles.get(unseal['item_handle'])
            bitlocker_vmk = extract_bitlocker_vmk(unseal)
            value = unseal['data']
            if bitlocker_vmk is not None:
                unseal['bitlocker_vmk'] = bitlocker_vmk
                data_offset += 12  # Skip the BitLocker clear-key header.
                value = bitlocker_vmk
                value_type = 'Plaintext BitLocker VMK'
            elif (len(value) > 8 + 12 + 16 and
                  int.from_bytes(value[:2], 'little') == len(value) and
                  value[2:6] == b'\x00\x00\x05\x00'):
                # FVE property entry (type 0), AES-CCM value (type 5).
                # The eight-byte header precedes a nonce, tag, and ciphertext.
                value_type = 'AES-CCM encrypted key'
            else:
                value_type = 'Unrecognized Unseal data'
        elif 'ciphertext' in unseal:
            value = unseal['ciphertext']
            value_type = 'TPM-encrypted Unseal data'
        else:
            return

        # Empty values are annotated over the two-byte TPM2B length field.
        first_byte = data_offset if value else data_offset - 2
        last_byte = data_offset + len(value) - 1
        self.annotate(packet_buffer[first_byte][1], packet_buffer[last_byte][2],
                      5, '%s (%s)' % (value.hex() or '<empty>', value_type))

    def locality(self, locality_number):
        if locality_number not in self.localities:
            self.localities[locality_number] = {
                'locality': locality_number,
                'command': [], 'response': [], 'pending': None,
                'command_warning': False, 'response_warning': False,
                'command_skipped': [], 'response_skipped': [],
                'ownership': 'unknown', 'request_use': None,
                'pending_request': None, 'been_seized': None,
                'command_ready': None, 'expect': None,
                'response_available': None, 'response_start_available': None,
                'phase': 'UNKNOWN', 'candidate': None,
                'command_trusted': True, 'command_boundary': False,
                'response_complete': False, 'response_retry': 0,
                'command_cancel_requested': False,
                'command_alignment': False, 'response_alignment': False,
                'command_recovered': False, 'response_recovered': False,
                'command_closed': False,
                'command_extra': [], 'response_extra': [],
                'command_declared_size': None, 'response_declared_size': None,
                'burst': BurstTracker(),
            }
        return self.localities[locality_number]

    def incomplete(self, state, kind, packet_buffer, end_sample, reason):
        if packet_buffer:
            packet_bytes = bytes(item[0] for item in packet_buffer)
            partial_packet = dict(
                locality=state['locality'], kind=kind, data=packet_bytes,
                status='incomplete', reason=reason,
                execution='unconfirmed', association='unknown',
                ownership=state['ownership'],
                start_sample=packet_buffer[0][1], end_sample=end_sample,
                declared_size=(int.from_bytes(packet_bytes[2:6], 'big')
                               if len(packet_bytes) >= 6 else None))
            self.annotate(packet_buffer[0][1], end_sample, 3,
                          'Incomplete %s (%d bytes): %s' %
                          (kind, len(packet_buffer), reason))
            self.annotate(packet_buffer[0][1], end_sample, 4,
                          packet_bytes.hex(' '))
            self.put(packet_buffer[0][1], end_sample, self.python_output,
                     ['INCOMPLETE', partial_packet])
        packet_buffer.clear()

    def discard(self, state, kind, end_sample, reason):
        self.flush_extra(state, kind, reason)
        self.incomplete(state, kind, state[kind + '_skipped'], end_sample,
                        'Unframed bytes: ' + reason)
        self.incomplete(state, kind, state[kind], end_sample, reason)
        state[kind + '_warning'] = False

    def flush_extra(self, state, kind, boundary_reason):
        extra_bytes = state[kind + '_extra']
        if not extra_bytes:
            return
        start_sample, end_sample = extra_bytes[0][1], extra_bytes[-1][2]
        data = bytes(item[0] for item in extra_bytes)
        record = dict(locality=state['locality'], kind=kind, status='extra',
                      reason='FIFO bytes after packet boundary', boundary_reason=boundary_reason,
                      data=data, start_sample=start_sample, end_sample=end_sample,
                      declared_size=state[kind + '_declared_size'],
                      association='unknown', execution='unconfirmed')
        self.put(start_sample, end_sample, self.python_output, ['EXTRA', record])
        self.annotate(start_sample, end_sample, 3, 'Extra %s FIFO bytes: %d' % (kind, len(data)))
        self.annotate(start_sample, end_sample, 4, data.hex(' '))
        extra_bytes.clear()

    def end(self):
        for state in self.localities.values():
            self.discard_packets(state, self.last_samplenum, 'Capture ended')

    def packet(self, state, kind, locality, start_sample, end_sample, value, burst_category):
        packet_buffer = state[kind]
        packet_buffer.append((value, start_sample, end_sample, burst_category))
        while len(packet_buffer) >= 10:
            packet_bytes = bytes(item[0] for item in packet_buffer[:10])
            tag = int.from_bytes(packet_bytes[:2], 'big')
            packet_size = int.from_bytes(packet_bytes[2:6], 'big')
            pending_command = state['pending'] if kind == 'response' else None
            command_context = pending_command['parsed'] if pending_command else None

            valid_tag = tag in (0x8001, 0x8002) or (
                kind == 'response' and tag == 0x00c4 and packet_size == 10 and
                int.from_bytes(packet_bytes[6:10], 'big') == 0x1e)
            header_problem = None
            if valid_tag and 10 <= packet_size <= self.maximum_packet_size and not state[kind + '_alignment']:
                header_problem = recovery_header_problem(
                    bytes(item[0] for item in packet_buffer[:26]), kind, command_context)
            if (not valid_tag or header_problem or
                    not 10 <= packet_size <= self.maximum_packet_size):
                # Slide past partial-capture bytes; reject unbounded lengths.
                if not state[kind + '_warning']:
                    self.annotate(
                        packet_buffer[0][1], end_sample, 3,
                        'Unframed %s bytes; searching for a TPM 2.0 header' %
                        kind)
                    state[kind + '_warning'] = True
                state[kind + '_skipped'].append(packet_buffer.pop(0))
                state[kind + '_alignment'] = False
                state[kind + '_recovered'] = True
                if kind == 'command':
                    state['command_trusted'] = False
                else:
                    state['pending'] = None
                if len(state[kind + '_skipped']) >= self.maximum_packet_size:
                    self.incomplete(state, kind, state[kind + '_skipped'],
                                    end_sample, 'Unframed bytes')
                continue
            break
        else:
            return

        self.incomplete(state, kind, state[kind + '_skipped'], end_sample,
                        'Unframed bytes before recovered header')
        if len(packet_buffer) < packet_size:
            return

        trailing_bytes = packet_buffer[packet_size:]
        del packet_buffer[packet_size:]
        end_sample = packet_buffer[-1][2]
        packet_bytes = bytes(item[0] for item in packet_buffer)
        packet_code = int.from_bytes(packet_bytes[6:10], 'big')
        label = (COMMAND_NAMES.get(packet_code, 'Unknown command 0x%08x' % packet_code)
                 if kind == 'command' else decode_response_code(packet_code)['name'])
        parsed_packet = parse_packet(packet_bytes, kind, command_context)
        packet_status = ('invalid' if parsed_packet['validation'] == 'invalid' else
                         'complete' if state[kind + '_alignment'] else 'candidate')
        command = pending_command['code'] if pending_command else (
            packet_code if kind == 'command' else None)
        association = 'unknown'
        if pending_command:
            association = ('confirmed' if
                           pending_command['accepted'] and
                           state['ownership'] == 'active' and
                           state['response_start_available'] is True and
                           state['response_alignment']
                           else 'observed')
        text = 'L%d %s, %d bytes' % (locality, label, packet_size)
        response_error = parsed_packet.get('response_code')
        if response_error and response_error['subject']:
            text += '; %s %d' % (response_error['subject'], response_error['index'])
        if kind == 'response' and command is not None:
            text += ' for ' + COMMAND_NAMES.get(command, '0x%08x' % command)

        burst_counts = empty_burst_counts()
        for item in packet_buffer:
            burst_counts[item[3]] += 1
        packet = dict(
            locality=locality, tag=tag, size=packet_size, code=packet_code,
            name=label, data=packet_bytes, command=command,
            status=packet_status, byte_completeness='complete',
            framing=('observed-boundary' if state[kind + '_alignment'] else
                     'recovered-header' if state[kind + '_recovered'] else 'boundary-unknown'),
            burst=state['burst'].summary(burst_counts),
            execution=('tpmGo-observed' if pending_command
                                          else 'unconfirmed'),
            association=association, ownership=state['ownership'],
            response_available=(state['response_start_available']
                                if kind == 'response' else None),
            start_sample=packet_buffer[0][1], end_sample=end_sample,
            command_start_sample=(pending_command['start_sample']
                                  if pending_command else None),
            response_retry=state['response_retry'] if kind == 'response' else 0)
        packet['parsed'] = parsed_packet
        if kind == 'response':
            packet['command_cancel_requested'] = state['command_cancel_requested']
            if command == 0x15e:
                packet['unseal'] = extract_unseal(packet, command_context)
                text += '; Unseal ' + packet['unseal']['status']
                self.annotate_unseal_value(packet['unseal'], packet_buffer, tag)
            self.track_object_handles(packet, pending_command)
        if kind == 'command':
            text += '; execution unconfirmed'
        else:
            text += '; association ' + association
        if packet_status != 'complete':
            text += '; ' + packet_status
        self.annotate(packet_buffer[0][1], end_sample,
                      1 if kind == 'command' else 2, text)
        self.annotate(packet_buffer[0][1], end_sample, 4, packet_bytes.hex(' '))
        if parsed_packet['validation'] == 'invalid':
            self.annotate(packet_buffer[0][1], end_sample, 3,
                          'Invalid TPM packet: ' + parsed_packet['validation_reason'])
        self.put(packet_buffer[0][1], end_sample, self.python_output,
                 [kind.upper(), packet])
        if kind == 'command':
            state['command_closed'] = True
            state['candidate'] = dict(
                code=packet_code, start_sample=packet_buffer[0][1],
                end_sample=end_sample, trusted=state['command_trusted'],
                boundary=state['command_boundary'], parsed=parsed_packet)
            state['phase'] = 'COMMAND COMPLETE'
        else:
            # Keep the association until acknowledgement/new command: retry
            # can replay even an already fully consumed response.
            state['response_complete'] = True
            state['response_available'] = None
            state['phase'] = 'RESPONSE COMPLETE'
        packet_buffer.clear()
        state[kind + '_declared_size'] = packet_size
        state[kind + '_extra'].extend((item[0], item[1], item[2]) for item in trailing_bytes)
        if trailing_bytes and kind == 'command':
            state['candidate']['trusted'] = False
        state[kind + '_warning'] = False

    def track_object_handles(self, response_packet, pending_command):
        """Track observed handle origins, not an inferred sealed-object identity."""
        if pending_command is None:
            return
        command = pending_command['parsed']
        response = response_packet['parsed']
        if (response_packet['association'] != 'confirmed' or
                response_packet['code'] or command['validation'] != 'valid' or
                response['validation'] != 'valid'):
            return
        command_code = pending_command['code']
        command_fields, response_fields = command['fields'], response['fields']
        if command_code == 0x153 and 'private_blob' in response_fields:
            blob_identity = self.object_blob_identity(response_fields)
            self.created_object_blobs[blob_identity] = pending_command['start_sample']
        if command_code == 0x162 and command['handles']:
            provenance = self.object_handles.get(command['handles'][0])
            if provenance is not None and response['parameter_validation'] == 'valid':
                self.saved_object_contexts[hashlib.sha256(response['parameters']).digest()] = dict(provenance)
        if command_code in (0x131, 0x157, 0x161) and response['handles']:
            handle = response['handles'][0]
            if handle >> 24 == 0x80:
                self.object_handles[handle] = dict(
                    source_command=command_code,
                    command_start_sample=pending_command['start_sample'],
                    response_start_sample=response_packet['start_sample'],
                    parent_handle=command['handles'][0] if command['handles'] else None)
                if command_code == 0x157 and 'private_blob' in command_fields:
                    self.object_handles[handle]['create_command_start_sample'] = self.created_object_blobs.get(
                        self.object_blob_identity(command_fields))
                if command_code == 0x161 and command['parameter_validation'] == 'valid':
                    self.object_handles[handle]['saved_context_origin'] = self.saved_object_contexts.get(
                        hashlib.sha256(command['parameters']).digest())
                response_packet['object_provenance'] = self.object_handles[handle]
        if command_code == 0x120 and 'persistent_handle' in command_fields:
            source_handle = command['handles'][1]
            persistent_handle = command_fields['persistent_handle']
            if source_handle == persistent_handle:
                self.object_handles.pop(persistent_handle, None)
            elif source_handle in self.object_handles:
                self.object_handles[persistent_handle] = dict(self.object_handles[source_handle])
        if command_code == 0x165 and command['handles']:
            self.object_handles.pop(command['handles'][0], None)

    @staticmethod
    def object_blob_identity(fields):
        private_blob, public_blob = fields['private_blob'], fields['public_blob']
        return hashlib.sha256(len(private_blob).to_bytes(2, 'big') + private_blob + public_blob).digest()

    def discard_packets(self, state, end_sample, reason):
        lifecycle_command = state['pending'] or state['candidate']
        if (lifecycle_command and lifecycle_command['code'] in
                (0x120, 0x131, 0x157, 0x161, 0x165) and
                not state['response_complete']):
            self.object_handles.clear()
        for stream in ('command', 'response'):
            self.discard(state, stream, end_sample, reason)
        state['pending'] = None
        state['candidate'] = None
        state['phase'] = 'UNKNOWN'
        state['command_trusted'] = False
        state['command_boundary'] = False
        state['command_ready'] = None
        state['expect'] = None
        state['response_available'] = None
        state['response_start_available'] = None
        state['response_complete'] = False
        state['response_retry'] = 0
        state['command_cancel_requested'] = False
        state['command_alignment'] = state['response_alignment'] = False
        state['command_recovered'] = state['response_recovered'] = False
        state['command_closed'] = False
        state['command_declared_size'] = state['response_declared_size'] = None
        state['burst'].invalidate()

    def access(self, state, value, is_write, end_sample):
        """PTP 1.06 section 6.5.2.4: writes request actions, reads observe state."""
        if is_write:
            if value & 0x02:
                state['request_use'] = True
            if value & 0x10:
                state['been_seized'] = False  # write-one-to-clear
            if value & 0x20:
                self.discard_packets(state, end_sample, 'Locality release')
                state['ownership'] = 'unknown'
                state['request_use'] = False
                if self.active_locality == state['locality']:
                    self.active_locality = None
            if value & 0x08:
                # A seize request alone does not prove success. Invalidate
                # possible victims conservatively until ACCESS confirms it.
                for other_state in self.localities.values():
                    if other_state['locality'] < state['locality']:
                        self.discard_packets(other_state, end_sample,
                                             'Possible locality seizure')
                        other_state['ownership'] = 'unknown'
                        if self.active_locality == other_state['locality']:
                            self.active_locality = None
            return
        if not value & 0x80:
            state['ownership'] = 'unknown'
            if self.active_locality == state['locality']:
                self.active_locality = None
            return
        state['request_use'] = bool(value & 0x02)
        state['pending_request'] = bool(value & 0x04)
        if value & 0x10 and state['been_seized'] is not True:
            self.discard_packets(state, end_sample, 'Locality was seized')
        state['been_seized'] = bool(value & 0x10)
        if value & 0x20:
            for other_state in self.localities.values():
                if other_state is not state:
                    self.discard_packets(other_state, end_sample,
                                         'Another locality is active')
                    other_state['ownership'] = 'inactive'
            self.active_locality = state['locality']
            state['ownership'] = 'active'
        else:
            self.discard_packets(state, end_sample, 'Locality is inactive')
            state['ownership'] = 'inactive'
            if self.active_locality == state['locality']:
                self.active_locality = None

    def status(self, state, value, is_write, start_sample, end_sample):
        """PTP 1.06 section 6.5.2.5, low STS byte only."""
        if not is_write:
            previous_response_available = state['response_available']
            state['command_ready'] = bool(value & 0x40)
            if state['command_ready']:
                self.discard_packets(state, end_sample, 'TPM reports commandReady')
                state['command_ready'] = True
                state['command_trusted'] = True
                state['command_boundary'] = True
                state['command_alignment'] = True
                state['phase'] = 'READY'
            state['expect'] = bool(value & 0x08) if value & 0x80 else None
            state['response_available'] = bool(value & 0x10) if value & 0x80 else None
            if (state['response_available'] is True and previous_response_available is not True and
                    state['phase'] in ('EXECUTING', 'RESPONSE RETRY')):
                # Counts sampled before response availability do not establish
                # the fresh response burst, including a split count read.
                state['burst'].invalidate()
            if state['response_available'] is False and state['response']:
                self.discard_packets(state, end_sample,
                                     'dataAvail cleared before response completion')
            if state['expect'] is False and state['command']:
                self.discard_packets(state, end_sample,
                                     'Expect cleared before command completion')
            return
        if value & 0x40:
            self.discard_packets(state, end_sample, 'commandReady')
            state['command_trusted'] = True
            state['command_boundary'] = True
            state['command_alignment'] = True
            state['phase'] = 'READY REQUESTED'
        if value & 0x20:
            candidate = state['candidate']
            eligible = (candidate is not None and candidate['trusted'] and
                        state['ownership'] != 'inactive' and
                        state['expect'] is not True and
                        candidate['parsed']['validation'] != 'invalid')
            state['pending'] = None
            if eligible:
                state['pending'] = dict(candidate, accepted=(
                    candidate['boundary'] and state['expect'] is False and
                    state['ownership'] == 'active' and
                    candidate['parsed']['validation'] == 'valid'))
            execution = dict(
                locality=state['locality'], command=candidate['code'] if eligible else None,
                command_start_sample=candidate['start_sample'] if eligible else None,
                command_end_sample=candidate['end_sample'] if eligible else None,
                status='execution-requested', association='observed' if eligible else 'unknown',
                ownership=state['ownership'], expect=state['expect'])
            self.put(start_sample, end_sample, self.python_output, ['EXECUTION', execution])
            self.annotate(start_sample, end_sample, 1,
                          'tpmGo; ' + ('captured command' if eligible else 'command unknown'))
            self.discard(state, 'command', end_sample, 'tpmGo before packet completion')
            self.discard(state, 'response', end_sample, 'new command executing')
            state['candidate'] = None
            state['command_closed'] = True
            state['response_complete'] = False
            state['response_available'] = None
            state['response_start_available'] = None
            state['response_retry'] = 0
            state['command_cancel_requested'] = False
            state['phase'] = 'EXECUTING'
            state['response_alignment'] = True
            state['response_recovered'] = False
            state['burst'].invalidate()
        if value & 0x02:
            self.discard(state, 'response', end_sample, 'responseRetry')
            state['response_complete'] = False
            state['response_available'] = None
            state['response_start_available'] = None
            state['response_retry'] += 1
            state['phase'] = 'RESPONSE RETRY'
            state['response_alignment'] = True
            state['response_recovered'] = False
            state['burst'].invalidate()

    def account_fifo_byte(self, state, kind, start_sample, end_sample):
        category, warn = state['burst'].account(kind)
        if warn:
            self.annotate(start_sample, end_sample, 3,
                          'FIFO transfer outside observed burst guarantee; waited transfers may be valid')
        return category

    def fifo(self, state, kind, start_sample, end_sample, value):
        if (state['command_closed'] if kind == 'command' else state['response_complete']):
            self.account_fifo_byte(state, kind, start_sample, end_sample)
            state[kind + '_extra'].append((value, start_sample, end_sample))
            if state['candidate'] is not None:
                state['candidate']['trusted'] = False
            if len(state[kind + '_extra']) >= self.maximum_packet_size:
                self.flush_extra(state, kind, 'Bounded extra-byte buffer full')
            return
        if kind == 'command':
            if state['response']:
                self.discard_packets(state, end_sample,
                                     'FIFO write interrupts response')
            if state['ownership'] == 'inactive':
                state['command_trusted'] = False
                state['command_alignment'] = False
            state['expect'] = None  # last poll preceded these new bytes
            state['command_ready'] = False
            state['phase'] = 'RECEIVING'
        else:
            if state['command'] or state['candidate'] is not None:
                self.discard_packets(state, end_sample, 'FIFO read before tpmGo')
            if not state['response']:
                if state['response_available'] is False or state['ownership'] == 'inactive':
                    state['pending'] = None
                    state['response_alignment'] = False
                state['response_start_available'] = state['response_available']
            state['phase'] = 'RESPONSE'
        burst_category = self.account_fifo_byte(state, kind, start_sample, end_sample)
        self.packet(state, kind, state['locality'], start_sample, end_sample, value, burst_category)

    def decode(self, start_sample, end_sample, data):
        kind, transaction = data
        if kind == 'RESET':
            for state in self.localities.values():
                self.discard_packets(
                    state, end_sample, 'LRESET# asserted')
            self.reset()
            return

        if kind != 'TRANSACTION':
            return
        if transaction['start'] != 5:
            if self.options['legacy_io'] != 'yes' or transaction['start'] != 0:
                return
        address = transaction['address']
        if address is not None and transaction['start'] != 5:
            address -= self.options['base']

        if transaction['status'] != 'ok':
            self.object_handles.clear()  # missing lifecycle traffic can stale a handle
            self.created_object_blobs.clear()
            self.saved_object_contexts.clear()
            self.annotate(start_sample, end_sample, 3,
                          'Invalid LPC transaction: ' + transaction['status'])
            # An unfinished address cannot identify the affected locality.
            if address is None or not 0 <= address < 0x5000:
                affected_localities = self.localities.values()
            else:
                affected_localities = (self.locality(address >> 12),)
            for state in affected_localities:
                self.discard_packets(
                    state, end_sample,
                    transaction.get('reason', 'invalid LPC transaction'))
                state['ownership'] = 'unknown'
                state['request_use'] = None
                state['pending_request'] = None
                state['been_seized'] = None
                state['burst'].set_mode(None)
                state['burst'].static_count = None
                if self.active_locality == state['locality']:
                    self.active_locality = None
            return

        if transaction['cycle_type'] not in ('I/O read', 'I/O write'):
            return
        if address is None or not 0 <= address < 0x5000:
            return

        locality, register_offset = address >> 12, address & 0xfff
        state = self.locality(locality)
        is_write = transaction['direction'] == 'write'
        register = next(
            (name for register_start, register_end, name in REGISTERS
             if register_start <= register_offset <= register_end),
            'Register 0x%03x' % register_offset)
        values = transaction['data']
        self.annotate(start_sample, end_sample, 0, 'L%d %s %s %s' % (
            locality, register, 'write' if is_write else 'read',
            ' '.join('%02x' % value for value in values)))

        if register_offset == 0 and values:
            self.access(state, values[0], is_write, end_sample)
        if register_offset == 0x18 and values:
            self.status(state, values[0], is_write, start_sample, end_sample)
        if register_offset == 0x1b and values and is_write:
            # PTP 1.06 section 6.5.2.5: cancellation is asynchronous;
            # the TPM still returns either its normal result or CANCELED.
            state['command_cancel_requested'] = bool(values[0] & 0x01)
        if register_offset == 0x15 and values and not is_write:
            state['burst'].set_mode(bool(values[0] & 0x01))
        if register_offset in (0x19, 0x1a) and values and not is_write:
            if state['response_available'] is True and state['expect'] is not True:
                direction = 'response'
            elif state['response_available'] is not True and (
                    state['expect'] is True or state['phase'] in
                    ('READY', 'READY REQUESTED', 'RECEIVING', 'COMMAND COMPLETE')):
                direction = 'command'
            else:
                direction = None
            if state['ownership'] == 'inactive':
                direction = None
            problem = state['burst'].observe(register_offset, values[0], direction)
            if problem:
                self.annotate(start_sample, end_sample, 3, problem)

        if register in ('TPM_DATA_FIFO', 'TPM_XDATA_FIFO'):
            stream = 'command' if is_write else 'response'
            for value in values:
                self.fifo(state, stream, start_sample, end_sample, value)
