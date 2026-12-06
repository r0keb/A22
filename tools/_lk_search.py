#!/usr/bin/env python3

from enum import Flag, auto

SOURCE_SHA256 = 'cfdf830176e2be5c200409b2e0ea271a922e48e5089b94f4d9b5a92fb5c2f174'
PATCH_ORDER = ('lk_device_corrupted_patch', 'lk_do_decision_patch', 'lk_userdata_wipe_patch', 'lk_is_sbc_patch', 'lk_warranty_bit_patch', 'lk_oem_img_auth_patch', 'lk_check_secure_boot_patch', 'lk_get_efuse_blow_status_patch', 'lk_avb_slot_verify_patch', 'lk_avb_safe_memcmp_patch', 'lk_avb_slot_verify_2_patch', 'lk_load_and_verify_vbmeta_patch', 'lk_enable_uart_logs_patch')
ANCHORS = {'lk_device_corrupted_patch': b"It can't be trusted and may not work properly.", 'lk_do_decision_patch': b'_do_decision', 'lk_userdata_wipe_patch': b'recovery\n--wipe_data\n--reason=ChangeDeviceState\n', 'lk_is_sbc_patch': b'[SEC_POLICY] lock_state(default) = 0x%x', 'lk_warranty_bit_patch': b'Set Warranty Bit : %s\n', 'lk_oem_img_auth_patch': b'[%s][oem] img auth fail (0x%x)\n', 'lk_check_secure_boot_patch': b'%s : Custom image, considered a FAC version', 'lk_get_efuse_blow_status_patch': b'%s: secure_lock %d\n', 'lk_avb_slot_verify_patch': b': Hash of data does not match digest in descriptor.\n', 'lk_avb_safe_memcmp_patch': b'Hash does not match!\n', 'lk_avb_slot_verify_2_patch': b'Error clearing avb.managed_verity_mode.\n', 'lk_load_and_verify_vbmeta_patch': b': Public key used to sign data does not match key in chain partition descriptor.\n', 'lk_enable_uart_logs_patch': b'mtk_printk_ctrl.disable_uart=1'}

class StepDirection(Flag):
    FORWARD = auto()
    BACKWARD = auto()

class Xref(Flag):
    BRANCH = auto()
    LOAD_STORE = auto()

class CpuState:

    def __init__(self):
        self._x = [0] * 32

    def __getitem__(self, key):
        return self._x[key]

    def __setitem__(self, key, value):
        self._x[key] = value

class RawPatchfinder32:

    def __init__(self, data: bytes, thumb: bool=False):
        self._data = data
        self._thumb = thumb

    def find(self, needle: bytes):
        return self._data.find(needle)

    @property
    def instruction_size(self) -> int:
        return 2 if self._thumb else 4

    @staticmethod
    def _align(n, alignment):
        return (n + alignment - 1) // alignment * alignment

    @staticmethod
    def _sign_extend(value: int, bits: int):
        sign_bit = 1 << bits - 1
        return (value & sign_bit - 1) - (value & sign_bit)

    def _decode_branch(self, instr: int, current_pc: int=0) -> tuple:
        if instr & 61440 == 53248:
            cond = instr >> 9 & 7
            if cond == 7:
                return (False, None)
            imm32 = (instr & 255) << 1
            delta = self._sign_extend(imm32, 32)
            destination = current_pc + delta + 2 * self.instruction_size
            return (True, destination)
        elif instr & 63488 == 61440:
            next_instr = self._instruction_at(current_pc + self.instruction_size)
            if next_instr & 53248 == 53248:
                s = instr >> 10 & 1
                j1 = next_instr >> 13 & 1
                j2 = next_instr >> 11 & 1
                i1 = ~(j1 ^ s) & 1
                i2 = ~(j2 ^ s) & 1
                imm10 = instr & 1023
                imm11 = next_instr & 2047
                imm32 = imm11 << 1 | imm10 << 12 | i2 << 22 | i1 << 23 | (4278190080 if s else 0)
                delta = self._sign_extend(imm32, 32)
                destination = current_pc + delta + 2 * self.instruction_size
                return (True, destination)
        else:
            pass
        return (False, None)

    def _instruction_at(self, offset: int) -> int:
        instr_bytes = self._data[offset:offset + self.instruction_size]
        return int.from_bytes(instr_bytes, byteorder='little')

    def _is_function_prologue(self, instr_addr: int, instr: int) -> bool:
        if instr & 65024 == 46080:
            with_lr = instr >> 8 & 1
            return with_lr
        elif instr == 59693:
            next_instr = self._instruction_at(instr_addr + self.instruction_size)
            with_lr = next_instr >> 8 & 1
            return with_lr
        return False

    def step(self, begin, callback, direction=StepDirection.FORWARD) -> int:
        if callback is None:
            raise RuntimeError('Cannot step without a valid callback')
        base_addr = 0
        text_size = len(self._data)
        if begin is None:
            begin = base_addr
        if not base_addr <= begin < base_addr + text_size:
            raise RuntimeError('Step address outside TEXT region range')
        code = self._data
        offset = begin - base_addr
        offset = offset - offset % self.instruction_size
        delta = 1 if direction == StepDirection.FORWARD else -1
        while True:
            instr_addr = base_addr + offset
            instr_bytes = code[offset:offset + self.instruction_size]
            instr = int.from_bytes(instr_bytes, byteorder='little')
            if len(instr_bytes) < self.instruction_size:
                break
            if not callback(instr_addr, instr):
                break
            offset += delta * self.instruction_size
        return instr_addr

    def calc(self, begin, callback):
        if callback is None:
            raise RuntimeError('Cannot calc without a valid callback')
        base_addr = 0
        if begin is None:
            begin = base_addr
        state = CpuState()

        def calc_callback(instr_addr: int, instr: int) -> bool:
            nonlocal state
            target_reg = None
            state[15] = instr_addr + self.instruction_size * 2
            if instr & 63488 == 18432:
                imm32 = (instr & 255) << 2
                target_reg = instr >> 8 & 7
                offset = self._align(instr_addr + self.instruction_size, 4) + imm32
                imm_value = int.from_bytes(self._data[offset:offset + 4], byteorder='little')
                state[target_reg] = imm_value
            elif instr & 65407 == 63583:
                next_instr = self._instruction_at(instr_addr + self.instruction_size)
                target_reg = next_instr >> 12 & 15
                delta = 1 if instr & 2048 == 2048 else -1
                imm32 = (next_instr & 4095) * delta
                offset = self._align(instr_addr + self.instruction_size, 4) + imm32
                imm_value = int.from_bytes(self._data[offset:offset + 4], byteorder='little')
                state[target_reg] = imm_value
            elif instr & 65280 == 17408:
                target_reg = instr & 7
                rm = instr >> 3 & 15
                state[target_reg] += state[rm]
            return callback(instr_addr, instr, target_reg, state)
        self.step(begin, calc_callback)

    def xrefs(self, to: int, kind=Xref.BRANCH, limit: int=None) -> set:
        result = set()
        base_addr = 0
        text_size = len(self._data)
        end_addr = base_addr + text_size

        def generic_xref_callback(instr_addr: int, instr: int) -> bool:
            nonlocal result
            if limit and len(result) >= limit:
                return False
            return instr_addr < end_addr

        def xref_branch_callback(instr_addr: int, instr: int) -> bool:
            nonlocal result
            is_branch, destination = self._decode_branch(instr, instr_addr)
            if is_branch and destination == to:
                result.add(instr_addr)
            return generic_xref_callback(instr_addr, instr)

        def xref_calc_callback(instr_addr: int, instr: int, target_reg: int | None, state: CpuState) -> bool:
            nonlocal result
            if target_reg is not None and state[target_reg] == to:
                result.add(instr_addr)
            return generic_xref_callback(instr_addr, instr)
        if kind == Xref.BRANCH:
            self.step(None, xref_branch_callback)
        else:
            self.calc(None, xref_calc_callback)
        return result

    def xref(self, ptr: int, kind=Xref.BRANCH):
        result = self.xrefs(ptr, kind, 1)
        return list(result)[0] if result else 0

    def beginning_of_function(self, begin) -> int:

        def bof_callback(instr_addr: int, instr: int) -> bool:
            return not self._is_function_prologue(instr_addr, instr)
        return self.step(begin, bof_callback, StepDirection.BACKWARD)

    def end_of_function(self, begin) -> int:

        def eof_callback(instr_addr: int, instr: int) -> bool:
            return not self._is_function_prologue(instr_addr, instr)
        return self.step(begin, eof_callback, StepDirection.FORWARD) - self.instruction_size

def prepare(lk, record, finder_class, choose_secure_boot_call):
    pf = finder_class(lk, thumb=True)
    avb_memcmp = 0

    def perform_patch(lk: bytes, at: int, what: bytes):
        record(lk, at, what)
        patch_len = len(what)
        orig_value = lk[at:at + patch_len]
        lk[at:at + patch_len] = what

    def patch_thumb_return(lk: bytes, at: int, value: int):
        first = int.from_bytes(lk[at:at + 2], 'little')
        second = int.from_bytes(lk[at + 2:at + 4], 'little')
        push16 = first & 65024 == 46080 and first & 256
        push32 = first == 59693 and second & 16384 and (not second & 32768)
        if not (push16 or push32) or not 0 <= value <= 255:
            raise RuntimeError(f'Unexpected Thumb function prologue at {at:#x}')
        perform_patch(lk, at, bytes([value, 32, 112, 71]))

    def lk_device_corrupted_patch(lk: bytes, pf: RawPatchfinder32):
        aItCanTBeTruste = pf.find(b"It can't be trusted and may not work properly.")
        if not aItCanTBeTruste:
            raise RuntimeError("Could not find string 'aItCanTBeTruste' !")
        ldr_to_aItCanTBeTruste = pf.xref(aItCanTBeTruste, kind=Xref.LOAD_STORE)
        if not ldr_to_aItCanTBeTruste:
            raise RuntimeError("Could not find load of 'aItCanTBeTruste' !")
        on_dm_verity_corruption_detected = pf.beginning_of_function(ldr_to_aItCanTBeTruste)
        if not on_dm_verity_corruption_detected:
            raise RuntimeError("Could not find entry point of function 'on_dm_verity_corruption_detected' !")
        beq_to_on_dm_verity_corruption_detected = pf.xref(on_dm_verity_corruption_detected, kind=Xref.BRANCH)
        if not beq_to_on_dm_verity_corruption_detected:
            raise RuntimeError("Could not find branch to 'beq_to_on_dm_verity_corruption_detected' !")
        branch = int.from_bytes(lk[beq_to_on_dm_verity_corruption_detected:beq_to_on_dm_verity_corruption_detected + 2], 'little')
        next_half = int.from_bytes(lk[beq_to_on_dm_verity_corruption_detected + 2:beq_to_on_dm_verity_corruption_detected + 4], 'little')
        if branch & 61440 == 53248 and branch >> 8 & 15 < 14:
            replacement = b'\x00\xbf'
        elif branch & 63488 == 61440 and next_half & 53248 == 53248:
            replacement = b'\x00\xbf\x00\xbf'
        else:
            raise RuntimeError('Unexpected dm-verity branch encoding')
        perform_patch(lk, beq_to_on_dm_verity_corruption_detected, replacement)

    def lk_do_decision_patch(lk: bytes, pf: RawPatchfinder32):
        aDoDecision = pf.find(b'_do_decision')
        if not aDoDecision:
            raise RuntimeError("Could not find string 'aDoDecision' !")
        ldr_to_aDoDecision = pf.xref(aDoDecision, kind=Xref.LOAD_STORE)
        if not ldr_to_aDoDecision:
            raise RuntimeError("Could not find load of 'aDoDecision' !")
        do_decision = pf.beginning_of_function(ldr_to_aDoDecision)
        if not do_decision:
            raise RuntimeError("Could not find entry point of function 'do_decision' !")
        patch_thumb_return(lk, do_decision, 0)

    def lk_userdata_wipe_patch(lk: bytes, pf: RawPatchfinder32):
        aRecoveryWipeDa = pf.find(b'recovery\n--wipe_data\n--reason=ChangeDeviceState\n')
        if not aRecoveryWipeDa:
            raise RuntimeError("Could not find string 'aRecoveryWipeDa' !")
        ldr_to_aRecoveryWipeDa = pf.xref(aRecoveryWipeDa, kind=Xref.LOAD_STORE)
        if not ldr_to_aRecoveryWipeDa:
            raise RuntimeError("Could not find load of 'aRecoveryWipeDa' !")
        userdata_wipe = pf.beginning_of_function(ldr_to_aRecoveryWipeDa)
        if not userdata_wipe:
            raise RuntimeError("Could not find entry point of function 'userdata_wipe' !")
        push_reg_lr = int.from_bytes(lk[userdata_wipe:userdata_wipe + pf.instruction_size], byteorder='little')
        pop_reg_pc = push_reg_lr ^ 1 << 11
        movs_r0_0x1 = b'\x01 '
        perform_patch(lk, userdata_wipe + pf.instruction_size, movs_r0_0x1 + pop_reg_pc.to_bytes(2, byteorder='little'))

    def lk_is_sbc_patch(lk: bytes, pf: RawPatchfinder32):
        aSecPolicyLockS_0 = pf.find(b'[SEC_POLICY] lock_state(default) = 0x%x')
        if not aSecPolicyLockS_0:
            raise RuntimeError("Could not find string 'aSecPolicyLockS_0' !")
        ldr_to_aSecPolicyLockS_0 = pf.xref(aSecPolicyLockS_0, kind=Xref.LOAD_STORE)
        if not ldr_to_aSecPolicyLockS_0:
            raise RuntimeError("Could not find load of 'aSecPolicyLockS_0' !")
        sec_boot = pf.beginning_of_function(ldr_to_aSecPolicyLockS_0)
        if not sec_boot:
            raise RuntimeError("Could not find entry point of function 'sec_boot' !")
        bl_to_sec_boot = pf.xref(sec_boot, kind=Xref.BRANCH)
        if not bl_to_sec_boot:
            raise RuntimeError("Could not find branch from 'is_sbc' to 'sec_boot' !")
        movw_r0_0x0 = b'O\xf0\x00\x00'
        perform_patch(lk, bl_to_sec_boot + 2 * pf.instruction_size, movw_r0_0x0)

    def lk_warranty_bit_patch(lk: bytes, pf: RawPatchfinder32):
        aSetWarrantyBit = pf.find(b'Set Warranty Bit : %s\n')
        if not aSetWarrantyBit:
            raise RuntimeError("Could not find string 'aSetWarrantyBit' !")
        ldr_to_aSetWarrantyBit = pf.xref(aSetWarrantyBit, kind=Xref.LOAD_STORE)
        if not ldr_to_aSetWarrantyBit:
            raise RuntimeError("Could not find load of 'aSetWarrantyBit' !")
        set_warranty_bit = pf.beginning_of_function(ldr_to_aSetWarrantyBit)
        if not set_warranty_bit:
            raise RuntimeError("Could not find entry point of function 'set_warranty_bit' !")
        patch_thumb_return(lk, set_warranty_bit, 0)

    def lk_oem_img_auth_patch(lk: bytes, pf: RawPatchfinder32):
        aSOemImgAuthFai = pf.find(b'[%s][oem] img auth fail (0x%x)\n')
        if not aSOemImgAuthFai:
            raise RuntimeError("Could not find string 'aSSecureLockD' !")
        ldr_to_aSOemImgAuthFai = pf.xref(aSOemImgAuthFai, kind=Xref.LOAD_STORE)
        if not ldr_to_aSOemImgAuthFai:
            raise RuntimeError("Could not find load of 'aSSecureLockD' !")
        memcmp_res_cmp = 0

        def memcmp_res_cmp_callback(instr_addr: int, instr: int) -> bool:
            nonlocal memcmp_res_cmp
            if instr & 64768 == 45312:
                memcmp_res_cmp = instr_addr
                return False
            return True
        pf.step(ldr_to_aSOemImgAuthFai, memcmp_res_cmp_callback, StepDirection.BACKWARD)
        if not memcmp_res_cmp:
            raise RuntimeError("Could not find check on 'memcmp' result value !")
        bl_to_memcmp = 0

        def bl_to_memcmp_callback(instr_addr: int, instr: int) -> bool:
            nonlocal bl_to_memcmp
            is_branch, _ = pf._decode_branch(instr, instr_addr)
            if is_branch:
                bl_to_memcmp = instr_addr
                return False
            return True
        pf.step(memcmp_res_cmp, bl_to_memcmp_callback, StepDirection.BACKWARD)
        if not bl_to_memcmp:
            raise RuntimeError("Could not find branch to 'memcmp' !")
        movw_r0_0x0 = b'O\xf0\x00\x00'
        perform_patch(lk, bl_to_memcmp, movw_r0_0x0)

    def lk_check_secure_boot_patch(lk: bytes, pf: RawPatchfinder32):
        aSCustomImageCo_1 = pf.find(b'%s : Custom image, considered a FAC version')
        if not aSCustomImageCo_1:
            raise RuntimeError("Could not find string 'aSCustomImageCo_1' !")
        ldr_to_aSCustomImageCo_1 = pf.xref(aSCustomImageCo_1, kind=Xref.LOAD_STORE)
        if not ldr_to_aSCustomImageCo_1:
            raise RuntimeError("Could not find load of 'aSCustomImageCo_1' !")
        check_image_fac = pf.beginning_of_function(ldr_to_aSCustomImageCo_1)
        if not check_image_fac:
            raise RuntimeError("Could not find entry point of function 'check_image_fac' !")
        bls_to_check_image_fac = pf.xrefs(check_image_fac, kind=Xref.BRANCH)
        if not bls_to_check_image_fac:
            raise RuntimeError("Could not find branch from 'check_secure_boot' to 'check_image_fac' !")
        bl_to_check_image_fac = choose_secure_boot_call(lk, bls_to_check_image_fac)
        movs_r1_0x0 = b'\x00!'
        str_r1_r0 = b'\x01`'
        str_r1_r0_0x54 = b'Ae'
        movw_r1_0x0 = b'O\xf0\x00\x01'
        perform_patch(lk, bl_to_check_image_fac, movs_r1_0x0 + str_r1_r0 + str_r1_r0_0x54 + movw_r1_0x0)

    def lk_get_efuse_blow_status_patch(lk: bytes, pf: RawPatchfinder32):
        aSSecureLockD = pf.find(b'%s: secure_lock %d\n')
        if not aSSecureLockD:
            raise RuntimeError("Could not find string 'aSSecureLockD' !")
        ldr_to_aSSecureLockD = pf.xref(aSSecureLockD, kind=Xref.LOAD_STORE)
        if not ldr_to_aSSecureLockD:
            raise RuntimeError("Could not find load of 'aSSecureLockD' !")
        get_efuse_blow_status = pf.beginning_of_function(ldr_to_aSSecureLockD)
        if not get_efuse_blow_status:
            raise RuntimeError("Could not find entry point of function 'get_efuse_blow_status' !")
        push_reg_lr = int.from_bytes(lk[get_efuse_blow_status:get_efuse_blow_status + pf.instruction_size], byteorder='little')
        pop_reg_pc = push_reg_lr ^ 1 << 11
        movs_r0_0x0 = b'\x00 '
        perform_patch(lk, get_efuse_blow_status + pf.instruction_size, movs_r0_0x0 + pop_reg_pc.to_bytes(2, byteorder='little'))

    def lk_avb_slot_verify_patch(lk: bytes, pf: RawPatchfinder32):
        aHashOfDataDoes = pf.find(b': Hash of data does not match digest in descriptor.\n')
        if not aHashOfDataDoes:
            raise RuntimeError("Could not find string 'aHashOfDataDoes' !")
        ldr_to_aHashOfDataDoes = pf.xref(aHashOfDataDoes, kind=Xref.LOAD_STORE)
        if not ldr_to_aHashOfDataDoes:
            raise RuntimeError("Could not find load of 'aHashOfDataDoes' !")
        avb_memcmp_res_cmp = 0

        def avb_memcmp_res_cmp_callback(instr_addr: int, instr: int) -> bool:
            nonlocal avb_memcmp_res_cmp
            if instr == 10240:
                avb_memcmp_res_cmp = instr_addr
                return False
            return True
        pf.step(ldr_to_aHashOfDataDoes, avb_memcmp_res_cmp_callback, StepDirection.BACKWARD)
        if not avb_memcmp_res_cmp:
            raise RuntimeError("Could not find check on 'avb_memcmp' result value !")
        bl_to_avb_memcmp = 0

        def bl_to_avb_memcmp_callback(instr_addr: int, instr: int) -> bool:
            nonlocal bl_to_avb_memcmp
            is_branch, _ = pf._decode_branch(instr, instr_addr)
            if is_branch:
                bl_to_avb_memcmp = instr_addr
                return False
            return True
        pf.step(avb_memcmp_res_cmp, bl_to_avb_memcmp_callback, StepDirection.BACKWARD)
        if not bl_to_avb_memcmp:
            raise RuntimeError("Could not find branch to 'avb_memcmp' !")
        movw_r0_0x0 = b'O\xf0\x00\x00'
        perform_patch(lk, bl_to_avb_memcmp, movw_r0_0x0)

    def lk_avb_safe_memcmp_patch(lk: bytes, pf: RawPatchfinder32):
        aHashDoesNotMat = pf.find(b'Hash does not match!\n')
        if not aHashDoesNotMat:
            raise RuntimeError("Could not find string 'aHashDoesNotMat' !")
        ldr_to_aHashDoesNotMat = pf.xref(aHashDoesNotMat, kind=Xref.LOAD_STORE)
        if not ldr_to_aHashDoesNotMat:
            raise RuntimeError("Could not find load of 'aHashDoesNotMat' !")
        avb_memcmp_res_cmp = 0

        def avb_memcmp_res_cmp_callback(instr_addr: int, instr: int) -> bool:
            nonlocal avb_memcmp_res_cmp
            if instr & 64768 == 45312:
                avb_memcmp_res_cmp = instr_addr
                return False
            return True
        pf.step(ldr_to_aHashDoesNotMat, avb_memcmp_res_cmp_callback, StepDirection.BACKWARD)
        if not avb_memcmp_res_cmp:
            raise RuntimeError("Could not find check on 'avb_memcmp' result value !")
        bl_to_avb_memcmp = 0

        def bl_to_avb_memcmp_callback(instr_addr: int, instr: int) -> bool:
            nonlocal avb_memcmp
            nonlocal bl_to_avb_memcmp
            is_branch, destination = pf._decode_branch(instr, instr_addr)
            if is_branch:
                avb_memcmp = destination
                bl_to_avb_memcmp = instr_addr
                return False
            return True
        pf.step(avb_memcmp_res_cmp, bl_to_avb_memcmp_callback, StepDirection.BACKWARD)
        if not bl_to_avb_memcmp:
            raise RuntimeError("Could not find branch to 'avb_memcmp' !")
        if not avb_memcmp:
            raise RuntimeError("Could not find address of 'avb_memcmp' !")
        movw_r0_0x0 = b'O\xf0\x00\x00'
        perform_patch(lk, bl_to_avb_memcmp, movw_r0_0x0)

    def lk_avb_slot_verify_2_patch(lk: bytes, pf: RawPatchfinder32):
        aErrorClearingA = pf.find(b'Error clearing avb.managed_verity_mode.\n')
        if not aErrorClearingA:
            raise RuntimeError("Could not find string 'aErrorClearingA' !")
        ldr_to_aErrorClearingA = pf.xref(aErrorClearingA, kind=Xref.LOAD_STORE)
        if not ldr_to_aErrorClearingA:
            raise RuntimeError("Could not find load of 'aErrorClearingA' !")
        cmp_r0_0x0_hit = 0
        avb_memcmp_res_cmp = 0

        def avb_memcmp_res_cmp_callback(instr_addr: int, instr: int) -> bool:
            nonlocal cmp_r0_0x0_hit
            nonlocal avb_memcmp_res_cmp
            if instr == 10240:
                cmp_r0_0x0_hit += 1
                if cmp_r0_0x0_hit == 2:
                    avb_memcmp_res_cmp = instr_addr
                    return False
            return True
        pf.step(ldr_to_aErrorClearingA, avb_memcmp_res_cmp_callback, StepDirection.BACKWARD)
        if not avb_memcmp_res_cmp:
            raise RuntimeError("Could not find check on 'avb_memcmp' result value !")
        bl_to_avb_memcmp = 0

        def bl_to_avb_memcmp_callback(instr_addr: int, instr: int) -> bool:
            nonlocal bl_to_avb_memcmp
            is_branch, _ = pf._decode_branch(instr, instr_addr)
            if is_branch:
                bl_to_avb_memcmp = instr_addr
                return False
            return True
        pf.step(avb_memcmp_res_cmp, bl_to_avb_memcmp_callback, StepDirection.BACKWARD)
        if not bl_to_avb_memcmp:
            raise RuntimeError("Could not find branch to 'avb_memcmp' !")
        movw_r0_0x0 = b'O\xf0\x00\x00'
        perform_patch(lk, bl_to_avb_memcmp, movw_r0_0x0)

    def lk_load_and_verify_vbmeta_patch(lk: bytes, pf: RawPatchfinder32):
        aPublicKeyUsedT = pf.find(b': Public key used to sign data does not match key in chain partition descriptor.\n')
        if not aPublicKeyUsedT:
            raise RuntimeError("Could not find string 'aPublicKeyUsedT' !")
        ldr_to_aPublicKeyUsedT = pf.xref(aPublicKeyUsedT, kind=Xref.LOAD_STORE)
        if not ldr_to_aPublicKeyUsedT:
            raise RuntimeError("Could not find load of 'aPublicKeyUsedT' !")
        load_and_verify_vbmeta = pf.beginning_of_function(ldr_to_aPublicKeyUsedT)
        if not load_and_verify_vbmeta:
            raise RuntimeError("Could not find entry point of function 'load_and_verify_vbmeta' !")
        load_and_verify_vbmeta_eof = pf.end_of_function(load_and_verify_vbmeta + pf.instruction_size)
        if not load_and_verify_vbmeta_eof:
            raise RuntimeError("Could not find epilogue of function 'load_and_verify_vbmeta' !")
        bls_to_avb_memcmp = set()

        def is_bl_to_avb_memcmp_callback(instr_addr: int, instr: int) -> bool:
            nonlocal bls_to_avb_memcmp
            is_branch, destination = pf._decode_branch(instr, instr_addr)
            if is_branch and destination == avb_memcmp:
                bls_to_avb_memcmp.add(instr_addr)
            return instr_addr <= load_and_verify_vbmeta_eof
        pf.step(load_and_verify_vbmeta, is_bl_to_avb_memcmp_callback)
        if len(bls_to_avb_memcmp) == 0:
            raise RuntimeError("Could not find any call to 'avb_memcmp' !")
        movw_r0_0x0 = b'O\xf0\x00\x00'
        for bl_to_avb_memcmp in bls_to_avb_memcmp:
            perform_patch(lk, bl_to_avb_memcmp, movw_r0_0x0)

    def lk_enable_uart_logs_patch(lk: bytes, pf: RawPatchfinder32):
        aMtkPrintkCtrlD = pf.find(b'mtk_printk_ctrl.disable_uart=1')
        if not aMtkPrintkCtrlD:
            raise RuntimeError("Could not find string 'aMtkPrintkCtrlD' !")
        mtk_printk_ctrl_disable_uart_0 = b'mtk_printk_ctrl.disable_uart=0'
        perform_patch(lk, aMtkPrintkCtrlD, mtk_printk_ctrl_disable_uart_0)
    return (pf, {'lk_device_corrupted_patch': lk_device_corrupted_patch, 'lk_do_decision_patch': lk_do_decision_patch, 'lk_userdata_wipe_patch': lk_userdata_wipe_patch, 'lk_is_sbc_patch': lk_is_sbc_patch, 'lk_warranty_bit_patch': lk_warranty_bit_patch, 'lk_oem_img_auth_patch': lk_oem_img_auth_patch, 'lk_check_secure_boot_patch': lk_check_secure_boot_patch, 'lk_get_efuse_blow_status_patch': lk_get_efuse_blow_status_patch, 'lk_avb_slot_verify_patch': lk_avb_slot_verify_patch, 'lk_avb_safe_memcmp_patch': lk_avb_safe_memcmp_patch, 'lk_avb_slot_verify_2_patch': lk_avb_slot_verify_2_patch, 'lk_load_and_verify_vbmeta_patch': lk_load_and_verify_vbmeta_patch, 'lk_enable_uart_logs_patch': lk_enable_uart_logs_patch})
