# SPDX-License-Identifier: GPL-2.0-or-later
"""Bounded TPM 2.0 envelope parsing; no HMAC verification or decryption.

Authority: TCG TPM Library 1.83 (2024-01-25), Part 3 sections 4–6 and
command tables; Part 2 sections 6.6, 8.4, 10.13, and TPM2B definitions.
"""

# Request/response handle counts for the commands named by this decoder.
# Unknown layouts remain unsupported; never assume that they have no handles.
COMMAND_HANDLES = {
    0x120: (2, 0), 0x121: (1, 0), 0x126: (1, 0), 0x129: (1, 0),
    0x12a: (1, 0), 0x131: (1, 1), 0x137: (2, 0), 0x13e: (1, 0),
    0x143: (0, 0), 0x144: (0, 0), 0x145: (0, 0), 0x14e: (2, 0),
    0x153: (1, 0), 0x157: (1, 1), 0x15b: (1, 1), 0x15c: (1, 0),
    0x15e: (1, 0), 0x161: (0, 1), 0x162: (1, 0), 0x165: (1, 0),
    0x169: (1, 0), 0x16b: (1, 0), 0x173: (1, 0), 0x176: (2, 1), 0x178: (0, 0),
    0x17a: (0, 0), 0x17b: (0, 0), 0x17e: (0, 0), 0x17f: (1, 0),
    0x181: (0, 0), 0x182: (1, 0), 0x185: (2, 0), 0x186: (0, 1),
}

FORMAT_ONE_ERRORS = {
    0x81: 'ASYMMETRIC', 0x82: 'ATTRIBUTES', 0x83: 'HASH', 0x84: 'VALUE',
    0x85: 'HIERARCHY', 0x87: 'KEY_SIZE', 0x88: 'MGF', 0x89: 'MODE',
    0x8a: 'TYPE', 0x8b: 'HANDLE', 0x8c: 'KDF', 0x8d: 'RANGE',
    0x8e: 'AUTH_FAIL', 0x8f: 'NONCE', 0x90: 'PP', 0x92: 'SCHEME',
    0x95: 'SIZE', 0x96: 'SYMMETRIC', 0x97: 'TAG', 0x98: 'SELECTOR',
    0x9a: 'INSUFFICIENT', 0x9b: 'SIGNATURE', 0x9c: 'KEY', 0x9d: 'POLICY_FAIL',
    0x9f: 'INTEGRITY', 0xa0: 'TICKET', 0xa1: 'RESERVED_BITS', 0xa2: 'BAD_AUTH',
    0xa3: 'EXPIRED', 0xa4: 'POLICY_CC', 0xa5: 'BINDING', 0xa6: 'CURVE',
    0xa7: 'ECC_POINT',
}
FORMAT_ZERO_ERRORS = {
    0x000: 'SUCCESS', 0x01e: 'BAD_TAG', 0x100: 'INITIALIZE', 0x101: 'FAILURE',
    0x103: 'SEQUENCE', 0x10b: 'PRIVATE', 0x119: 'HMAC', 0x120: 'DISABLED',
    0x121: 'EXCLUSIVE', 0x124: 'AUTH_TYPE', 0x125: 'AUTH_MISSING',
    0x126: 'POLICY', 0x127: 'PCR', 0x128: 'PCR_CHANGED', 0x12d: 'UPGRADE',
    0x12e: 'TOO_MANY_CONTEXTS', 0x12f: 'AUTH_UNAVAILABLE', 0x130: 'REBOOT',
    0x131: 'UNBALANCED', 0x142: 'COMMAND_SIZE', 0x143: 'COMMAND_CODE',
    0x144: 'AUTHSIZE', 0x145: 'AUTH_CONTEXT', 0x146: 'NV_RANGE',
    0x147: 'NV_SIZE', 0x148: 'NV_LOCKED', 0x149: 'NV_AUTHORIZATION',
    0x14a: 'NV_UNINITIALIZED', 0x14b: 'NV_SPACE', 0x14c: 'NV_DEFINED',
    0x150: 'BAD_CONTEXT', 0x151: 'CPHASH', 0x152: 'PARENT', 0x153: 'NEEDS_TEST',
    0x154: 'NO_RESULT', 0x155: 'SENSITIVE',
    0x901: 'CONTEXT_GAP', 0x902: 'OBJECT_MEMORY', 0x903: 'SESSION_MEMORY',
    0x904: 'MEMORY', 0x905: 'SESSION_HANDLES', 0x906: 'OBJECT_HANDLES',
    0x907: 'LOCALITY', 0x908: 'YIELDED', 0x909: 'CANCELED', 0x90a: 'TESTING',
    0x920: 'NV_RATE', 0x921: 'LOCKOUT', 0x922: 'RETRY', 0x923: 'NV_UNAVAILABLE',
}


def decode_response_code(response_code):
    """Keep the full value and decode format-one subject/index independently."""
    subject, index = None, None
    if response_code & 0x80 and response_code <= 0xfff:
        base_code = response_code & 0xbf
        if response_code & 0x40:
            subject, index = 'parameter', (response_code >> 8) & 15
        elif response_code & 0x800:
            subject, index = 'session', (response_code >> 8) & 7
        elif response_code & 0x700:
            subject, index = 'handle', (response_code >> 8) & 7
        category = 'format-one'
        suffix = FORMAT_ONE_ERRORS.get(base_code)
    else:
        base_code = response_code
        category = ('success' if not response_code else
                    'vendor' if response_code & 0x400 else
                    'warning' if response_code & 0x900 == 0x900 else 'format-zero')
        suffix = FORMAT_ZERO_ERRORS.get(base_code)
        if 0x910 <= base_code <= 0x916:
            suffix = 'REFERENCE_H%d' % (base_code - 0x910)
        if 0x918 <= base_code <= 0x91e:
            suffix = 'REFERENCE_S%d' % (base_code - 0x918)
    return dict(code=response_code, base_code=base_code, category=category,
                name='TPM_RC_' + suffix if suffix else 'Unknown response 0x%08x' % response_code,
                subject=subject, index=index)


class PacketFormatError(ValueError):
    pass


def recovery_header_problem(packet_bytes, kind, command_context):
    """Reject impossible lengths early when scanning unanchored bytes.

    Never scan inside an anchored packet body just because it contains a tag.
    Unknown layouts may stay incomplete rather than inventing a new boundary.
    """
    tag = int.from_bytes(packet_bytes[:2], 'big')
    size = int.from_bytes(packet_bytes[2:6], 'big')
    code = int.from_bytes(packet_bytes[6:10], 'big')
    if kind == 'response' and code:
        if size != 10 or tag != (0x00c4 if code == 0x1e else 0x8001):
            return 'Invalid error-response boundary'
        return None
    command_code = code if kind == 'command' else (
        command_context['code'] if command_context else None)
    handle_counts = COMMAND_HANDLES.get(command_code)
    if handle_counts is None:
        return None
    handle_end = 10 + 4 * handle_counts[0 if kind == 'command' else 1]
    if size < handle_end + (13 if kind == 'command' else 9) * (tag == 0x8002):
        return 'Declared size cannot contain handles and authorization'
    fixed_parameters = {0x143: 1, 0x144: 2, 0x145: 2, 0x15e: 0,
                        0x17b: 2, 0x165: 0, 0x162: 0, 0x173: 0,
                        0x169: 0, 0x16b: 0, 0x120: 4}
    if kind == 'command' and command_code in fixed_parameters:
        expected_parameters = fixed_parameters[command_code]
        if tag == 0x8001 and size != handle_end + expected_parameters:
            return 'Declared size disagrees with fixed command parameters'
        if tag == 0x8002 and len(packet_bytes) >= handle_end + 4:
            authorization_size = int.from_bytes(packet_bytes[handle_end:handle_end + 4], 'big')
            if authorization_size < 9 or size != handle_end + 4 + authorization_size + expected_parameters:
                return 'Declared size disagrees with authorizationSize and parameters'
    return None


class Reader:
    def __init__(self, data):
        self.data = data
        self.position = 0

    def take(self, byte_count, field_name):
        if byte_count < 0 or byte_count > len(self.data) - self.position:
            raise PacketFormatError('Truncated or oversized ' + field_name)
        start_position = self.position
        self.position += byte_count
        return self.data[start_position:self.position]

    def integer(self, byte_count, field_name):
        return int.from_bytes(self.take(byte_count, field_name), 'big')

    def sized(self, field_name, maximum_size=None):
        byte_count = self.integer(2, field_name + ' size')
        if maximum_size is not None and byte_count > maximum_size:
            raise PacketFormatError(field_name + ' exceeds maximum size')
        return self.take(byte_count, field_name)

    def finish(self, field_name):
        if self.position != len(self.data):
            raise PacketFormatError('Extra bytes in ' + field_name)


def parse_sessions(authorization_bytes, is_command):
    reader = Reader(authorization_bytes)
    sessions = []
    while reader.position < len(authorization_bytes):
        if len(sessions) == 3:
            raise PacketFormatError('More than three authorization sessions')
        session_handle = reader.integer(4, 'session handle') if is_command else None
        nonce = reader.sized('session nonce', 64)
        attributes = reader.integer(1, 'session attributes')
        if attributes & 0x18 or (not is_command and attributes & 0x04):
            raise PacketFormatError('Reserved session attributes are set')
        if attributes & 0x06 and not attributes & 0x80:
            raise PacketFormatError('Audit attributes without audit session')
        authorization = reader.sized('session authorization', 64)
        if is_command:
            if session_handle == 0x40000009:
                if nonce or attributes & ~0x01:
                    raise PacketFormatError('Invalid password authorization session')
            elif session_handle >> 24 not in (0x02, 0x03):
                raise PacketFormatError('Invalid authorization session handle')
        sessions.append(dict(handle=session_handle, nonce=nonce,
                             attributes=attributes, authorization=authorization,
                             encrypt=bool(attributes & 0x40), decrypt=bool(attributes & 0x20),
                             continue_session=bool(attributes & 1)))
    if not sessions:
        raise PacketFormatError('Session tag with no authorization sessions')
    for attribute in ('encrypt', 'decrypt'):
        if sum(session[attribute] for session in sessions) > 1:
            raise PacketFormatError('Multiple ' + attribute + ' sessions')
    if sum(bool(session['attributes'] & 0x80) for session in sessions) > 1:
        raise PacketFormatError('Multiple audit sessions')
    return sessions


def validate_session_response(command_context, response_sessions):
    command_sessions = command_context['sessions']
    if len(command_sessions) != len(response_sessions):
        raise PacketFormatError('Command/response authorization count mismatch')
    for command_session, response_session in zip(command_sessions, response_sessions):
        if command_session['handle'] == 0x40000009:
            if (response_session['nonce'] or response_session['authorization'] or
                    response_session['attributes'] != 1):
                raise PacketFormatError('Invalid password authorization response')
        else:
            if (command_session['attributes'] & 0xe1) != (response_session['attributes'] & 0xe1):
                raise PacketFormatError('Command/response session attributes mismatch')


def decode_parameters(command_code, kind, parameters, encrypted):
    """Validate selected layouts; opaque structures remain explicitly limited."""
    reader = Reader(parameters)
    fields = {}
    if command_code == 0x15e and kind == 'response':
        out_data = reader.sized('Unseal outData', 128)
        reader.finish('Unseal response parameters')
        fields['protected_out_data' if encrypted else 'out_data'] = out_data
        return 'protected' if encrypted else 'valid', fields
    if encrypted:
        return 'protected', fields
    if command_code in (0x144, 0x145):
        if kind == 'command':
            startup_type = reader.integer(2, 'startup/shutdown type')
            if startup_type not in (0, 1):
                raise PacketFormatError('Invalid startup/shutdown type')
            fields['startup_type'] = startup_type
    elif command_code == 0x143:
        if kind == 'command':
            full_test = reader.integer(1, 'fullTest')
            if full_test not in (0, 1):
                raise PacketFormatError('Invalid fullTest')
            fields['full_test'] = bool(full_test)
    elif command_code == 0x17b:
        if kind == 'command':
            fields['bytes_requested'] = reader.integer(2, 'bytesRequested')
        else:
            fields['random_bytes'] = reader.sized('randomBytes', 64)
    elif command_code == 0x15e:
        pass  # The Unseal command has handles and authorization, no parameters.
    elif command_code in (0x161, 0x162):
        if (command_code == 0x161 and kind == 'command') or (command_code == 0x162 and kind == 'response'):
            fields['context_sequence'] = reader.integer(8, 'context sequence')
            fields['saved_handle'] = reader.integer(4, 'savedHandle')
            fields['hierarchy'] = reader.integer(4, 'context hierarchy')
            fields['context_blob'] = reader.sized('contextBlob')
    elif command_code == 0x120:
        if kind == 'command':
            fields['persistent_handle'] = reader.integer(4, 'persistentHandle')
    elif command_code in (0x165, 0x173, 0x169, 0x16b):
        if kind == 'response' and command_code in (0x173, 0x169):
            return 'unsupported', fields
    elif command_code == 0x157:
        if kind == 'command':
            fields['private_blob'] = reader.sized('inPrivate')
            fields['public_blob'] = reader.sized('inPublic')
        else:
            fields['name'] = reader.sized('name', 68)
    elif command_code in (0x131, 0x153):
        if kind == 'response':
            if command_code == 0x153:
                fields['private_blob'] = reader.sized('outPrivate')
            fields['public_blob'] = reader.sized('outPublic')
            fields['creation_data'] = reader.sized('creationData')
            fields['creation_hash'] = reader.sized('creationHash', 64)
            fields['creation_ticket_tag'] = reader.integer(2, 'creation ticket tag')
            if fields['creation_ticket_tag'] != 0x8021:
                raise PacketFormatError('Invalid creation ticket tag')
            fields['creation_ticket_hierarchy'] = reader.integer(4, 'creation ticket hierarchy')
            fields['creation_ticket_digest'] = reader.sized('creation ticket digest', 64)
            if command_code == 0x131:
                fields['name'] = reader.sized('name', 68)
        else:
            sensitive = Reader(reader.sized('inSensitive'))
            fields['user_auth'] = sensitive.sized('userAuth', 64)
            fields['sensitive_data'] = sensitive.sized('sensitive data', 128)
            sensitive.finish('inSensitive')
            fields['public_blob'] = reader.sized('inPublic')
            fields['outside_info'] = reader.sized('outsideInfo', 64)
            selection_count = reader.integer(4, 'creation PCR selection count')
            if selection_count > (len(parameters) - reader.position) // 3:
                raise PacketFormatError('Oversized creation PCR selection count')
            fields['creation_pcr'] = []
            for _ in range(selection_count):
                hash_algorithm = reader.integer(2, 'PCR hash algorithm')
                selection_size = reader.integer(1, 'PCR selection size')
                fields['creation_pcr'].append(dict(hash_algorithm=hash_algorithm,
                    selection=reader.take(selection_size, 'PCR selection')))
    else:
        return 'unsupported', fields
    reader.finish('command parameters' if kind == 'command' else 'response parameters')
    return 'valid', fields


def parse_packet(packet_bytes, kind, command_context=None):
    """Return explicit envelope/parameter validation without discarding raw bytes."""
    result = dict(validation='invalid', validation_reason=None,
                  parameter_validation='unsupported', handles=[], sessions=[],
                  parameters=None, fields={}, response_parameter_encrypted=None,
                  command_parameter_encrypted=None, tag=None, code=None)
    try:
        reader = Reader(packet_bytes)
        tag = reader.integer(2, 'tag')
        declared_size = reader.integer(4, 'packet size')
        code = reader.integer(4, 'command/response code')
        result.update(tag=tag, code=code)
        if declared_size != len(packet_bytes):
            raise PacketFormatError('Declared packet size differs from observed bytes')
        if kind not in ('command', 'response'):
            raise PacketFormatError('Unknown packet direction')
        if kind == 'response':
            result['response_code'] = decode_response_code(code)
            if code:
                expected_tag = 0x00c4 if code == 0x1e else 0x8001
                if tag != expected_tag or declared_size != 10:
                    raise PacketFormatError('Error response must have the required tag and ten bytes')
                result.update(validation='valid', parameter_validation='valid', parameters=b'')
                return result
        if tag not in (0x8001, 0x8002):
            raise PacketFormatError('Invalid TPM 2.0 tag')
        command_code = code if kind == 'command' else (
            command_context['code'] if command_context else None)
        handle_counts = COMMAND_HANDLES.get(command_code)
        if handle_counts is None:
            result.update(validation='unsupported', validation_reason='Command handle layout unknown')
            return result
        if kind == 'response' and command_context['validation'] != 'valid':
            result.update(validation='unsupported', validation_reason='Command envelope not validated')
            return result
        if kind == 'response' and tag != command_context['tag']:
            raise PacketFormatError('Successful response tag differs from command')
        handle_count = handle_counts[0 if kind == 'command' else 1]
        result['handles'] = [reader.integer(4, 'command/response handle') for _ in range(handle_count)]
        if tag == 0x8002:
            area_size = reader.integer(4, 'authorizationSize' if kind == 'command' else 'parameterSize')
            if kind == 'command':
                if area_size < 9:
                    raise PacketFormatError('authorizationSize is less than nine bytes')
                result['sessions'] = parse_sessions(reader.take(area_size, 'authorization area'), True)
                parameters = reader.take(len(packet_bytes) - reader.position, 'parameters')
            else:
                parameters = reader.take(area_size, 'response parameters')
                result['sessions'] = parse_sessions(reader.take(len(packet_bytes) - reader.position, 'authorization area'), False)
                result['response_parameter_encrypted'] = any(
                    session['encrypt'] for session in result['sessions'])
                validate_session_response(command_context, result['sessions'])
        else:
            parameters = reader.take(len(packet_bytes) - reader.position, 'parameters')
        reader.finish('packet')
        sessions = result['sessions']
        result.update(parameters=parameters,
                      response_parameter_encrypted=any(session['encrypt'] for session in sessions),
                      command_parameter_encrypted=any(session['decrypt'] for session in sessions),
                      validation='valid')
        if command_code == 0x15e and kind == 'command' and not sessions:
            raise PacketFormatError('Unseal requires an authorization session')
        if command_code == 0x15e and kind == 'command':
            if result['handles'][0] >> 24 not in (0x80, 0x81):
                raise PacketFormatError('Unseal requires an object handle')
            if result['command_parameter_encrypted']:
                raise PacketFormatError('Unseal has no command parameter to decrypt')
        encrypted = result['command_parameter_encrypted'] if kind == 'command' else result['response_parameter_encrypted']
        if kind == 'response':
            # Either side's encryption flag blocks plaintext interpretation.
            encrypted = encrypted or command_context['response_parameter_encrypted']
            result['response_parameter_encrypted'] = bool(encrypted)
        result['parameter_validation'], result['fields'] = decode_parameters(command_code, kind, parameters, encrypted)
    except PacketFormatError as error:
        result.update(validation='invalid', validation_reason=str(error), parameter_validation='invalid')
        # Never expose partially parsed plaintext fields as validated output.
        result['fields'] = {}
    return result


def extract_unseal(response_packet, command_context):
    """Expose plaintext or ciphertext only from a confirmed, validated exchange."""
    parsed = response_packet['parsed']
    if response_packet['code']:
        return dict(status='error', reason='Unseal returned a non-success response')
    exchange_confirmed = (
        response_packet['association'] == 'confirmed' and
        command_context is not None and command_context['validation'] == 'valid' and
        command_context['parameter_validation'] == 'valid' and
        parsed['validation'] == 'valid')
    if parsed['response_parameter_encrypted'] or (
            command_context and command_context['response_parameter_encrypted']):
        protected_result = dict(status='protected', reason='Response parameter encryption indicated')
        if exchange_confirmed and parsed['parameter_validation'] == 'protected':
            ciphertext = parsed['fields']['protected_out_data']
            protected_result.update(ciphertext=ciphertext, size=len(ciphertext),
                                    item_handle=command_context['handles'][0])
        return protected_result
    if not exchange_confirmed or parsed['parameter_validation'] != 'valid':
        return dict(status='unavailable', reason='Exchange association or packet structure not confirmed')
    return dict(status='plaintext', data=parsed['fields']['out_data'],
                size=len(parsed['fields']['out_data']), item_handle=command_context['handles'][0])


def extract_bitlocker_vmk(unseal_result):
    """Recognize the supported BitLocker plaintext key structure, not arbitrary outData.

    Little-endian header: size=44, version=1, reserved=0, method=0x2003.
    Layout: libyal/libbde BDE format, 'FVE AES-CCM encrypted key / Unencrypted
    data'; the method identifies a VMK in the Bordes BitLocker analysis (2011).
    Unlike spi_tpm's header search, require the entire validated Unseal payload.
    """
    if unseal_result['status'] != 'plaintext':
        return None
    unsealed_data = unseal_result['data']
    supported_header = bytes.fromhex('2c0000000100000003200000')
    if len(unsealed_data) != 44 or unsealed_data[:12] != supported_header:
        return None
    return unsealed_data[12:]
