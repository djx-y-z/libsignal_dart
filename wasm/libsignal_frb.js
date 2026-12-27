var libsignal_frb_wasm_bindgen = (function(exports) {
    let script_src;
    if (typeof document !== 'undefined' && document.currentScript !== null) {
        script_src = new URL(document.currentScript.src, location.href).toString();
    }

    class WorkerPool {
        static __wrap(ptr) {
            const obj = Object.create(WorkerPool.prototype);
            obj.__wbg_ptr = ptr;
            WorkerPoolFinalization.register(obj, obj.__wbg_ptr, obj);
            return obj;
        }
        __destroy_into_raw() {
            const ptr = this.__wbg_ptr;
            this.__wbg_ptr = 0;
            WorkerPoolFinalization.unregister(this);
            return ptr;
        }
        free() {
            const ptr = this.__destroy_into_raw();
            wasm.__wbg_workerpool_free(ptr, 0);
        }
        /**
         * @param {number | null} [initial]
         * @param {string | null} [script_src]
         * @param {string | null} [worker_js_preamble]
         * @param {string | null} [wasm_bindgen_name]
         * @returns {WorkerPool}
         */
        static new(initial, script_src, worker_js_preamble, wasm_bindgen_name) {
            try {
                const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
                var ptr0 = isLikeNone(script_src) ? 0 : passStringToWasm0(script_src, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                var len0 = WASM_VECTOR_LEN;
                var ptr1 = isLikeNone(worker_js_preamble) ? 0 : passStringToWasm0(worker_js_preamble, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                var len1 = WASM_VECTOR_LEN;
                var ptr2 = isLikeNone(wasm_bindgen_name) ? 0 : passStringToWasm0(wasm_bindgen_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                var len2 = WASM_VECTOR_LEN;
                wasm.workerpool_new(retptr, isLikeNone(initial) ? Number.MAX_SAFE_INTEGER : (initial) >>> 0, ptr0, len0, ptr1, len1, ptr2, len2);
                var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
                var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
                var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
                if (r2) {
                    throw takeObject(r1);
                }
                return WorkerPool.__wrap(r0);
            } finally {
                wasm.__wbindgen_add_to_stack_pointer(16);
            }
        }
        /**
         * Creates a new `WorkerPool` which immediately creates `initial` workers.
         *
         * The pool created here can be used over a long period of time, and it
         * will be initially primed with `initial` workers. Currently workers are
         * never released or gc'd until the whole pool is destroyed.
         *
         * # Errors
         *
         * Returns any error that may happen while a JS web worker is created and a
         * message is sent to it.
         * @param {number} initial
         * @param {string} script_src
         * @param {string} worker_js_preamble
         * @param {string} wasm_bindgen_name
         */
        constructor(initial, script_src, worker_js_preamble, wasm_bindgen_name) {
            try {
                const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
                const ptr0 = passStringToWasm0(script_src, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                const len0 = WASM_VECTOR_LEN;
                const ptr1 = passStringToWasm0(worker_js_preamble, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                const len1 = WASM_VECTOR_LEN;
                const ptr2 = passStringToWasm0(wasm_bindgen_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                const len2 = WASM_VECTOR_LEN;
                wasm.workerpool_new_raw(retptr, initial, ptr0, len0, ptr1, len1, ptr2, len2);
                var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
                var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
                var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
                if (r2) {
                    throw takeObject(r1);
                }
                this.__wbg_ptr = r0;
                WorkerPoolFinalization.register(this, this.__wbg_ptr, this);
                return this;
            } finally {
                wasm.__wbindgen_add_to_stack_pointer(16);
            }
        }
    }
    if (Symbol.dispose) WorkerPool.prototype[Symbol.dispose] = WorkerPool.prototype.free;
    exports.WorkerPool = WorkerPool;

    /**
     * @param {number} call_id
     * @param {any} ptr_
     * @param {number} rust_vec_len_
     * @param {number} data_len_
     */
    function frb_dart_fn_deliver_output(call_id, ptr_, rust_vec_len_, data_len_) {
        wasm.frb_dart_fn_deliver_output(call_id, addHeapObject(ptr_), rust_vec_len_, data_len_);
    }
    exports.frb_dart_fn_deliver_output = frb_dart_fn_deliver_output;

    /**
     * # Safety
     *
     * This should never be called manually.
     * @param {any} handle
     * @param {any} dart_handler_port
     * @returns {number}
     */
    function frb_dart_opaque_dart2rust_encode(handle, dart_handler_port) {
        const ret = wasm.frb_dart_opaque_dart2rust_encode(addHeapObject(handle), addHeapObject(dart_handler_port));
        return ret >>> 0;
    }
    exports.frb_dart_opaque_dart2rust_encode = frb_dart_opaque_dart2rust_encode;

    /**
     * @param {number} ptr
     */
    function frb_dart_opaque_drop_thread_box_persistent_handle(ptr) {
        wasm.frb_dart_opaque_drop_thread_box_persistent_handle(ptr);
    }
    exports.frb_dart_opaque_drop_thread_box_persistent_handle = frb_dart_opaque_drop_thread_box_persistent_handle;

    /**
     * @param {number} ptr
     * @returns {any}
     */
    function frb_dart_opaque_rust2dart_decode(ptr) {
        const ret = wasm.frb_dart_opaque_rust2dart_decode(ptr);
        return takeObject(ret);
    }
    exports.frb_dart_opaque_rust2dart_decode = frb_dart_opaque_rust2dart_decode;

    /**
     * @returns {number}
     */
    function frb_get_rust_content_hash() {
        const ret = wasm.frb_get_rust_content_hash();
        return ret;
    }
    exports.frb_get_rust_content_hash = frb_get_rust_content_hash;

    /**
     * @param {number} func_id
     * @param {any} port_
     * @param {any} ptr_
     * @param {number} rust_vec_len_
     * @param {number} data_len_
     */
    function frb_pde_ffi_dispatcher_primary(func_id, port_, ptr_, rust_vec_len_, data_len_) {
        wasm.frb_pde_ffi_dispatcher_primary(func_id, addHeapObject(port_), addHeapObject(ptr_), rust_vec_len_, data_len_);
    }
    exports.frb_pde_ffi_dispatcher_primary = frb_pde_ffi_dispatcher_primary;

    /**
     * @param {number} func_id
     * @param {any} ptr_
     * @param {number} rust_vec_len_
     * @param {number} data_len_
     * @returns {any}
     */
    function frb_pde_ffi_dispatcher_sync(func_id, ptr_, rust_vec_len_, data_len_) {
        const ret = wasm.frb_pde_ffi_dispatcher_sync(func_id, addHeapObject(ptr_), rust_vec_len_, data_len_);
        return takeObject(ret);
    }
    exports.frb_pde_ffi_dispatcher_sync = frb_pde_ffi_dispatcher_sync;

    /**
     * ## Safety
     * This function reclaims a raw pointer created by [`TransferClosure`], and therefore
     * should **only** be used in conjunction with it.
     * Furthermore, the WASM module in the worker must have been initialized with the shared
     * memory from the host JS scope.
     * @param {number} payload
     * @param {any[]} transfer
     */
    function receive_transfer_closure(payload, transfer) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
            const ptr0 = passArrayJsValueToWasm0(transfer, wasm.__wbindgen_export);
            const len0 = WASM_VECTOR_LEN;
            wasm.receive_transfer_closure(retptr, payload, ptr0, len0);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            if (r1) {
                throw takeObject(r0);
            }
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    exports.receive_transfer_closure = receive_transfer_closure;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerAes256GcmSiv(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerAes256GcmSiv(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerAes256GcmSiv = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerAes256GcmSiv;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerDecryptionErrorMessage(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerDecryptionErrorMessage(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerDecryptionErrorMessage = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerDecryptionErrorMessage;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerFingerprint(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerFingerprint(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerFingerprint = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerFingerprint;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerIdentityKeyPair(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerIdentityKeyPair(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerIdentityKeyPair = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerIdentityKeyPair;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberKeyPair(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberKeyPair(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberKeyPair = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberKeyPair;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPreKeyRecord(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPreKeyRecord(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPreKeyRecord = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPreKeyRecord;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPublicKey(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPublicKey(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPublicKey = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPublicKey;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberSecretKey(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberSecretKey(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberSecretKey = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberSecretKey;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPlaintextContent(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPlaintextContent(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPlaintextContent = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPlaintextContent;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyBundle(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyBundle(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyBundle = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyBundle;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyRecord(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyRecord(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyRecord = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyRecord;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeySignalMessage(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeySignalMessage(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeySignalMessage = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeySignalMessage;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPrivateKey(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPrivateKey(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPrivateKey = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPrivateKey;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerProtocolAddress(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerProtocolAddress(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerProtocolAddress = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerProtocolAddress;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPublicKey(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPublicKey(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPublicKey = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPublicKey;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyDistributionMessage(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyDistributionMessage(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyDistributionMessage = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyDistributionMessage;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyMessage(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyMessage(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyMessage = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyMessage;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSessionRecord(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSessionRecord(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSessionRecord = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSessionRecord;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignalMessage(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignalMessage(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignalMessage = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignalMessage;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignedPreKeyRecord(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignedPreKeyRecord(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignedPreKeyRecord = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignedPreKeyRecord;

    /**
     * @param {number} ptr
     */
    function rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerUnidentifiedSenderMessageContent(ptr) {
        wasm.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerUnidentifiedSenderMessageContent(ptr);
    }
    exports.rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerUnidentifiedSenderMessageContent = rust_arc_decrement_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerUnidentifiedSenderMessageContent;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerAes256GcmSiv(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerAes256GcmSiv(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerAes256GcmSiv = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerAes256GcmSiv;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerDecryptionErrorMessage(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerDecryptionErrorMessage(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerDecryptionErrorMessage = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerDecryptionErrorMessage;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerFingerprint(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerFingerprint(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerFingerprint = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerFingerprint;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerIdentityKeyPair(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerIdentityKeyPair(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerIdentityKeyPair = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerIdentityKeyPair;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberKeyPair(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberKeyPair(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberKeyPair = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberKeyPair;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPreKeyRecord(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPreKeyRecord(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPreKeyRecord = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPreKeyRecord;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPublicKey(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPublicKey(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPublicKey = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberPublicKey;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberSecretKey(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberSecretKey(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberSecretKey = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerKyberSecretKey;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPlaintextContent(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPlaintextContent(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPlaintextContent = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPlaintextContent;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyBundle(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyBundle(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyBundle = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyBundle;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyRecord(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyRecord(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyRecord = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeyRecord;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeySignalMessage(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeySignalMessage(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeySignalMessage = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPreKeySignalMessage;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPrivateKey(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPrivateKey(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPrivateKey = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPrivateKey;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerProtocolAddress(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerProtocolAddress(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerProtocolAddress = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerProtocolAddress;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPublicKey(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPublicKey(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPublicKey = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerPublicKey;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyDistributionMessage(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyDistributionMessage(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyDistributionMessage = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyDistributionMessage;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyMessage(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyMessage(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyMessage = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSenderKeyMessage;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSessionRecord(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSessionRecord(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSessionRecord = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSessionRecord;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignalMessage(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignalMessage(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignalMessage = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignalMessage;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignedPreKeyRecord(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignedPreKeyRecord(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignedPreKeyRecord = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerSignedPreKeyRecord;

    /**
     * @param {number} ptr
     */
    function rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerUnidentifiedSenderMessageContent(ptr) {
        wasm.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerUnidentifiedSenderMessageContent(ptr);
    }
    exports.rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerUnidentifiedSenderMessageContent = rust_arc_increment_strong_count_RustOpaque_flutter_rust_bridgefor_generatedRustAutoOpaqueInnerUnidentifiedSenderMessageContent;

    function wasm_start_callback() {
        wasm.wasm_start_callback();
    }
    exports.wasm_start_callback = wasm_start_callback;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__address__ProtocolAddress_device_id(that) {
        const ret = wasm.wire__crate__api__address__ProtocolAddress_device_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__address__ProtocolAddress_device_id = wire__crate__api__address__ProtocolAddress_device_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__address__ProtocolAddress_name(that) {
        const ret = wasm.wire__crate__api__address__ProtocolAddress_name(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__address__ProtocolAddress_name = wire__crate__api__address__ProtocolAddress_name;

    /**
     * @param {string} name
     * @param {number} device_id
     * @returns {any}
     */
    function wire__crate__api__address__ProtocolAddress_new(name, device_id) {
        const ptr0 = passStringToWasm0(name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__address__ProtocolAddress_new(ptr0, len0, device_id);
        return takeObject(ret);
    }
    exports.wire__crate__api__address__ProtocolAddress_new = wire__crate__api__address__ProtocolAddress_new;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_device_id(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_device_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_device_id = wire__crate__api__bundle__PreKeyBundle_device_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_identity_key(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_identity_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_identity_key = wire__crate__api__bundle__PreKeyBundle_identity_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_id(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_id = wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_public(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_public(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_public = wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_public;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_signature(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_signature(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_signature = wire__crate__api__bundle__PreKeyBundle_kyber_pre_key_signature;

    /**
     * @param {number} registration_id
     * @param {number} device_id
     * @param {any} pre_key_id
     * @param {Uint8Array | null | undefined} pre_key_public
     * @param {number} signed_pre_key_id
     * @param {Uint8Array} signed_pre_key_public
     * @param {Uint8Array} signed_pre_key_signature
     * @param {Uint8Array} identity_key
     * @param {number} kyber_pre_key_id
     * @param {Uint8Array} kyber_pre_key_public
     * @param {Uint8Array} kyber_pre_key_signature
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_new(registration_id, device_id, pre_key_id, pre_key_public, signed_pre_key_id, signed_pre_key_public, signed_pre_key_signature, identity_key, kyber_pre_key_id, kyber_pre_key_public, kyber_pre_key_signature) {
        var ptr0 = isLikeNone(pre_key_public) ? 0 : passArray8ToWasm0(pre_key_public, wasm.__wbindgen_export);
        var len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(signed_pre_key_public, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(signed_pre_key_signature, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        const ptr3 = passArray8ToWasm0(identity_key, wasm.__wbindgen_export);
        const len3 = WASM_VECTOR_LEN;
        const ptr4 = passArray8ToWasm0(kyber_pre_key_public, wasm.__wbindgen_export);
        const len4 = WASM_VECTOR_LEN;
        const ptr5 = passArray8ToWasm0(kyber_pre_key_signature, wasm.__wbindgen_export);
        const len5 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_new(registration_id, device_id, addHeapObject(pre_key_id), ptr0, len0, signed_pre_key_id, ptr1, len1, ptr2, len2, ptr3, len3, kyber_pre_key_id, ptr4, len4, ptr5, len5);
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_new = wire__crate__api__bundle__PreKeyBundle_new;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_pre_key_id(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_pre_key_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_pre_key_id = wire__crate__api__bundle__PreKeyBundle_pre_key_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_pre_key_public(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_pre_key_public(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_pre_key_public = wire__crate__api__bundle__PreKeyBundle_pre_key_public;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_registration_id(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_registration_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_registration_id = wire__crate__api__bundle__PreKeyBundle_registration_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_signed_pre_key_id(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_signed_pre_key_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_signed_pre_key_id = wire__crate__api__bundle__PreKeyBundle_signed_pre_key_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_signed_pre_key_public(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_signed_pre_key_public(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_signed_pre_key_public = wire__crate__api__bundle__PreKeyBundle_signed_pre_key_public;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__bundle__PreKeyBundle_signed_pre_key_signature(that) {
        const ret = wasm.wire__crate__api__bundle__PreKeyBundle_signed_pre_key_signature(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__bundle__PreKeyBundle_signed_pre_key_signature = wire__crate__api__bundle__PreKeyBundle_signed_pre_key_signature;

    /**
     * @param {any} that
     * @param {Uint8Array} ciphertext
     * @param {Uint8Array} nonce
     * @param {Uint8Array} associated_data
     * @returns {any}
     */
    function wire__crate__api__crypto__Aes256GcmSiv_decrypt(that, ciphertext, nonce, associated_data) {
        const ptr0 = passArray8ToWasm0(ciphertext, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(nonce, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(associated_data, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__crypto__Aes256GcmSiv_decrypt(addHeapObject(that), ptr0, len0, ptr1, len1, ptr2, len2);
        return takeObject(ret);
    }
    exports.wire__crate__api__crypto__Aes256GcmSiv_decrypt = wire__crate__api__crypto__Aes256GcmSiv_decrypt;

    /**
     * @param {any} that
     * @param {Uint8Array} plaintext
     * @param {Uint8Array} nonce
     * @param {Uint8Array} associated_data
     * @returns {any}
     */
    function wire__crate__api__crypto__Aes256GcmSiv_encrypt(that, plaintext, nonce, associated_data) {
        const ptr0 = passArray8ToWasm0(plaintext, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(nonce, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(associated_data, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__crypto__Aes256GcmSiv_encrypt(addHeapObject(that), ptr0, len0, ptr1, len1, ptr2, len2);
        return takeObject(ret);
    }
    exports.wire__crate__api__crypto__Aes256GcmSiv_encrypt = wire__crate__api__crypto__Aes256GcmSiv_encrypt;

    /**
     * @param {Uint8Array} key
     * @returns {any}
     */
    function wire__crate__api__crypto__Aes256GcmSiv_new(key) {
        const ptr0 = passArray8ToWasm0(key, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__crypto__Aes256GcmSiv_new(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__crypto__Aes256GcmSiv_new = wire__crate__api__crypto__Aes256GcmSiv_new;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__crypto__Fingerprint_clone_fingerprint(that) {
        const ret = wasm.wire__crate__api__crypto__Fingerprint_clone_fingerprint(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__crypto__Fingerprint_clone_fingerprint = wire__crate__api__crypto__Fingerprint_clone_fingerprint;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__crypto__Fingerprint_display_string(that) {
        const ret = wasm.wire__crate__api__crypto__Fingerprint_display_string(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__crypto__Fingerprint_display_string = wire__crate__api__crypto__Fingerprint_display_string;

    /**
     * @param {number} iterations
     * @param {number} version
     * @param {Uint8Array} local_identifier
     * @param {Uint8Array} local_public_key
     * @param {Uint8Array} remote_identifier
     * @param {Uint8Array} remote_public_key
     * @returns {any}
     */
    function wire__crate__api__crypto__Fingerprint_new(iterations, version, local_identifier, local_public_key, remote_identifier, remote_public_key) {
        const ptr0 = passArray8ToWasm0(local_identifier, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(local_public_key, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(remote_identifier, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        const ptr3 = passArray8ToWasm0(remote_public_key, wasm.__wbindgen_export);
        const len3 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__crypto__Fingerprint_new(iterations, version, ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3);
        return takeObject(ret);
    }
    exports.wire__crate__api__crypto__Fingerprint_new = wire__crate__api__crypto__Fingerprint_new;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__crypto__Fingerprint_scannable_encoding(that) {
        const ret = wasm.wire__crate__api__crypto__Fingerprint_scannable_encoding(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__crypto__Fingerprint_scannable_encoding = wire__crate__api__crypto__Fingerprint_scannable_encoding;

    /**
     * @param {Uint8Array} fingerprint1
     * @param {Uint8Array} fingerprint2
     * @returns {any}
     */
    function wire__crate__api__crypto__fingerprint_compare(fingerprint1, fingerprint2) {
        const ptr0 = passArray8ToWasm0(fingerprint1, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(fingerprint2, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__crypto__fingerprint_compare(ptr0, len0, ptr1, len1);
        return takeObject(ret);
    }
    exports.wire__crate__api__crypto__fingerprint_compare = wire__crate__api__crypto__fingerprint_compare;

    /**
     * @param {number} output_length
     * @param {Uint8Array} input_key_material
     * @param {Uint8Array} salt
     * @param {Uint8Array} info
     * @returns {any}
     */
    function wire__crate__api__crypto__hkdf_derive(output_length, input_key_material, salt, info) {
        const ptr0 = passArray8ToWasm0(input_key_material, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(salt, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(info, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__crypto__hkdf_derive(output_length, ptr0, len0, ptr1, len1, ptr2, len2);
        return takeObject(ret);
    }
    exports.wire__crate__api__crypto__hkdf_derive = wire__crate__api__crypto__hkdf_derive;

    /**
     * @param {any} port_
     * @param {string} sender_name
     * @param {number} sender_device_id
     * @param {string} distribution_id
     * @param {any} load_sender_key
     * @param {any} store_sender_key
     * @param {any} get_identity_key_pair
     */
    function wire__crate__api__group_session__create_sender_key_distribution_message_with_callbacks(port_, sender_name, sender_device_id, distribution_id, load_sender_key, store_sender_key, get_identity_key_pair) {
        const ptr0 = passStringToWasm0(sender_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(distribution_id, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len1 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__group_session__create_sender_key_distribution_message_with_callbacks(addHeapObject(port_), ptr0, len0, sender_device_id, ptr1, len1, addHeapObject(load_sender_key), addHeapObject(store_sender_key), addHeapObject(get_identity_key_pair));
    }
    exports.wire__crate__api__group_session__create_sender_key_distribution_message_with_callbacks = wire__crate__api__group_session__create_sender_key_distribution_message_with_callbacks;

    /**
     * @param {any} port_
     * @param {string} sender_name
     * @param {number} sender_device_id
     * @param {string} distribution_id
     * @param {Uint8Array} ciphertext
     * @param {any} load_sender_key
     * @param {any} store_sender_key
     */
    function wire__crate__api__group_session__group_decrypt_with_callbacks(port_, sender_name, sender_device_id, distribution_id, ciphertext, load_sender_key, store_sender_key) {
        const ptr0 = passStringToWasm0(sender_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(distribution_id, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(ciphertext, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__group_session__group_decrypt_with_callbacks(addHeapObject(port_), ptr0, len0, sender_device_id, ptr1, len1, ptr2, len2, addHeapObject(load_sender_key), addHeapObject(store_sender_key));
    }
    exports.wire__crate__api__group_session__group_decrypt_with_callbacks = wire__crate__api__group_session__group_decrypt_with_callbacks;

    /**
     * @param {any} port_
     * @param {string} sender_name
     * @param {number} sender_device_id
     * @param {string} distribution_id
     * @param {Uint8Array} plaintext
     * @param {any} load_sender_key
     * @param {any} store_sender_key
     * @param {any} get_identity_key_pair
     */
    function wire__crate__api__group_session__group_encrypt_with_callbacks(port_, sender_name, sender_device_id, distribution_id, plaintext, load_sender_key, store_sender_key, get_identity_key_pair) {
        const ptr0 = passStringToWasm0(sender_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(distribution_id, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(plaintext, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__group_session__group_encrypt_with_callbacks(addHeapObject(port_), ptr0, len0, sender_device_id, ptr1, len1, ptr2, len2, addHeapObject(load_sender_key), addHeapObject(store_sender_key), addHeapObject(get_identity_key_pair));
    }
    exports.wire__crate__api__group_session__group_encrypt_with_callbacks = wire__crate__api__group_session__group_encrypt_with_callbacks;

    /**
     * @param {any} port_
     * @param {string} sender_name
     * @param {number} sender_device_id
     * @param {string} distribution_id
     * @param {Uint8Array} distribution_message
     * @param {any} load_sender_key
     * @param {any} store_sender_key
     */
    function wire__crate__api__group_session__process_sender_key_distribution_message_with_callbacks(port_, sender_name, sender_device_id, distribution_id, distribution_message, load_sender_key, store_sender_key) {
        const ptr0 = passStringToWasm0(sender_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(distribution_id, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(distribution_message, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__group_session__process_sender_key_distribution_message_with_callbacks(addHeapObject(port_), ptr0, len0, sender_device_id, ptr1, len1, ptr2, len2, addHeapObject(load_sender_key), addHeapObject(store_sender_key));
    }
    exports.wire__crate__api__group_session__process_sender_key_distribution_message_with_callbacks = wire__crate__api__group_session__process_sender_key_distribution_message_with_callbacks;

    /**
     * @param {string} _library_path
     * @returns {any}
     */
    function wire__crate__api__init__init_libsignal(_library_path) {
        const ptr0 = passStringToWasm0(_library_path, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__init__init_libsignal(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__init__init_libsignal = wire__crate__api__init__init_libsignal;

    /**
     * @returns {any}
     */
    function wire__crate__api__init__is_libsignal_initialized() {
        const ret = wasm.wire__crate__api__init__is_libsignal_initialized();
        return takeObject(ret);
    }
    exports.wire__crate__api__init__is_libsignal_initialized = wire__crate__api__init__is_libsignal_initialized;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__keys__IdentityKeyPair_deserialize(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__keys__IdentityKeyPair_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__IdentityKeyPair_deserialize = wire__crate__api__keys__IdentityKeyPair_deserialize;

    /**
     * @param {any} private_key
     * @param {any} public_key
     * @returns {any}
     */
    function wire__crate__api__keys__IdentityKeyPair_from_keys(private_key, public_key) {
        const ret = wasm.wire__crate__api__keys__IdentityKeyPair_from_keys(addHeapObject(private_key), addHeapObject(public_key));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__IdentityKeyPair_from_keys = wire__crate__api__keys__IdentityKeyPair_from_keys;

    /**
     * @returns {any}
     */
    function wire__crate__api__keys__IdentityKeyPair_generate() {
        const ret = wasm.wire__crate__api__keys__IdentityKeyPair_generate();
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__IdentityKeyPair_generate = wire__crate__api__keys__IdentityKeyPair_generate;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__keys__IdentityKeyPair_private_key(that) {
        const ret = wasm.wire__crate__api__keys__IdentityKeyPair_private_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__IdentityKeyPair_private_key = wire__crate__api__keys__IdentityKeyPair_private_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__keys__IdentityKeyPair_public_key(that) {
        const ret = wasm.wire__crate__api__keys__IdentityKeyPair_public_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__IdentityKeyPair_public_key = wire__crate__api__keys__IdentityKeyPair_public_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__keys__IdentityKeyPair_serialize(that) {
        const ret = wasm.wire__crate__api__keys__IdentityKeyPair_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__IdentityKeyPair_serialize = wire__crate__api__keys__IdentityKeyPair_serialize;

    /**
     * @param {any} that
     * @param {Uint8Array} message
     * @returns {any}
     */
    function wire__crate__api__keys__IdentityKeyPair_sign(that, message) {
        const ptr0 = passArray8ToWasm0(message, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__keys__IdentityKeyPair_sign(addHeapObject(that), ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__IdentityKeyPair_sign = wire__crate__api__keys__IdentityKeyPair_sign;

    /**
     * @param {any} that
     * @param {any} other_identity
     * @returns {any}
     */
    function wire__crate__api__keys__IdentityKeyPair_sign_alternate_identity(that, other_identity) {
        const ret = wasm.wire__crate__api__keys__IdentityKeyPair_sign_alternate_identity(addHeapObject(that), addHeapObject(other_identity));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__IdentityKeyPair_sign_alternate_identity = wire__crate__api__keys__IdentityKeyPair_sign_alternate_identity;

    /**
     * @param {any} that
     * @param {any} public_key
     * @returns {any}
     */
    function wire__crate__api__keys__PrivateKey_agree(that, public_key) {
        const ret = wasm.wire__crate__api__keys__PrivateKey_agree(addHeapObject(that), addHeapObject(public_key));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PrivateKey_agree = wire__crate__api__keys__PrivateKey_agree;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__keys__PrivateKey_clone_key(that) {
        const ret = wasm.wire__crate__api__keys__PrivateKey_clone_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PrivateKey_clone_key = wire__crate__api__keys__PrivateKey_clone_key;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__keys__PrivateKey_deserialize(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__keys__PrivateKey_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PrivateKey_deserialize = wire__crate__api__keys__PrivateKey_deserialize;

    /**
     * @returns {any}
     */
    function wire__crate__api__keys__PrivateKey_generate() {
        const ret = wasm.wire__crate__api__keys__PrivateKey_generate();
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PrivateKey_generate = wire__crate__api__keys__PrivateKey_generate;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__keys__PrivateKey_get_public_key(that) {
        const ret = wasm.wire__crate__api__keys__PrivateKey_get_public_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PrivateKey_get_public_key = wire__crate__api__keys__PrivateKey_get_public_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__keys__PrivateKey_serialize(that) {
        const ret = wasm.wire__crate__api__keys__PrivateKey_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PrivateKey_serialize = wire__crate__api__keys__PrivateKey_serialize;

    /**
     * @param {any} that
     * @param {Uint8Array} message
     * @returns {any}
     */
    function wire__crate__api__keys__PrivateKey_sign(that, message) {
        const ptr0 = passArray8ToWasm0(message, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__keys__PrivateKey_sign(addHeapObject(that), ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PrivateKey_sign = wire__crate__api__keys__PrivateKey_sign;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__keys__PublicKey_clone_key(that) {
        const ret = wasm.wire__crate__api__keys__PublicKey_clone_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PublicKey_clone_key = wire__crate__api__keys__PublicKey_clone_key;

    /**
     * @param {any} that
     * @param {any} other
     * @returns {any}
     */
    function wire__crate__api__keys__PublicKey_compare(that, other) {
        const ret = wasm.wire__crate__api__keys__PublicKey_compare(addHeapObject(that), addHeapObject(other));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PublicKey_compare = wire__crate__api__keys__PublicKey_compare;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__keys__PublicKey_deserialize(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__keys__PublicKey_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PublicKey_deserialize = wire__crate__api__keys__PublicKey_deserialize;

    /**
     * @param {any} that
     * @param {any} other
     * @returns {any}
     */
    function wire__crate__api__keys__PublicKey_equals(that, other) {
        const ret = wasm.wire__crate__api__keys__PublicKey_equals(addHeapObject(that), addHeapObject(other));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PublicKey_equals = wire__crate__api__keys__PublicKey_equals;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__keys__PublicKey_get_public_key_bytes(that) {
        const ret = wasm.wire__crate__api__keys__PublicKey_get_public_key_bytes(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PublicKey_get_public_key_bytes = wire__crate__api__keys__PublicKey_get_public_key_bytes;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__keys__PublicKey_serialize(that) {
        const ret = wasm.wire__crate__api__keys__PublicKey_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PublicKey_serialize = wire__crate__api__keys__PublicKey_serialize;

    /**
     * @param {any} that
     * @param {Uint8Array} message
     * @param {Uint8Array} signature
     * @returns {any}
     */
    function wire__crate__api__keys__PublicKey_verify(that, message, signature) {
        const ptr0 = passArray8ToWasm0(message, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(signature, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__keys__PublicKey_verify(addHeapObject(that), ptr0, len0, ptr1, len1);
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__PublicKey_verify = wire__crate__api__keys__PublicKey_verify;

    /**
     * @param {any} public_key
     * @param {any} private_key
     * @returns {any}
     */
    function wire__crate__api__keys__identity_keypair_serialize_raw(public_key, private_key) {
        const ret = wasm.wire__crate__api__keys__identity_keypair_serialize_raw(addHeapObject(public_key), addHeapObject(private_key));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__identity_keypair_serialize_raw = wire__crate__api__keys__identity_keypair_serialize_raw;

    /**
     * @param {any} public_key
     * @param {any} private_key
     * @param {any} other_identity
     * @returns {any}
     */
    function wire__crate__api__keys__identity_keypair_sign_alternate_identity_raw(public_key, private_key, other_identity) {
        const ret = wasm.wire__crate__api__keys__identity_keypair_sign_alternate_identity_raw(addHeapObject(public_key), addHeapObject(private_key), addHeapObject(other_identity));
        return takeObject(ret);
    }
    exports.wire__crate__api__keys__identity_keypair_sign_alternate_identity_raw = wire__crate__api__keys__identity_keypair_sign_alternate_identity_raw;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberKeyPair_clone_key(that) {
        const ret = wasm.wire__crate__api__kyber__KyberKeyPair_clone_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberKeyPair_clone_key = wire__crate__api__kyber__KyberKeyPair_clone_key;

    /**
     * @param {any} public_key
     * @param {any} secret_key
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberKeyPair_from_keys(public_key, secret_key) {
        const ret = wasm.wire__crate__api__kyber__KyberKeyPair_from_keys(addHeapObject(public_key), addHeapObject(secret_key));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberKeyPair_from_keys = wire__crate__api__kyber__KyberKeyPair_from_keys;

    /**
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberKeyPair_generate() {
        const ret = wasm.wire__crate__api__kyber__KyberKeyPair_generate();
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberKeyPair_generate = wire__crate__api__kyber__KyberKeyPair_generate;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberKeyPair_get_public_key(that) {
        const ret = wasm.wire__crate__api__kyber__KyberKeyPair_get_public_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberKeyPair_get_public_key = wire__crate__api__kyber__KyberKeyPair_get_public_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberKeyPair_get_secret_key(that) {
        const ret = wasm.wire__crate__api__kyber__KyberKeyPair_get_secret_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberKeyPair_get_secret_key = wire__crate__api__kyber__KyberKeyPair_get_secret_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPreKeyRecord_clone_record(that) {
        const ret = wasm.wire__crate__api__kyber__KyberPreKeyRecord_clone_record(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPreKeyRecord_clone_record = wire__crate__api__kyber__KyberPreKeyRecord_clone_record;

    /**
     * @param {number} id
     * @param {any} timestamp
     * @param {any} key_pair
     * @param {Uint8Array} signature
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPreKeyRecord_create(id, timestamp, key_pair, signature) {
        const ptr0 = passArray8ToWasm0(signature, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__kyber__KyberPreKeyRecord_create(id, addHeapObject(timestamp), addHeapObject(key_pair), ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPreKeyRecord_create = wire__crate__api__kyber__KyberPreKeyRecord_create;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPreKeyRecord_deserialize(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__kyber__KyberPreKeyRecord_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPreKeyRecord_deserialize = wire__crate__api__kyber__KyberPreKeyRecord_deserialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPreKeyRecord_get_key_pair(that) {
        const ret = wasm.wire__crate__api__kyber__KyberPreKeyRecord_get_key_pair(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPreKeyRecord_get_key_pair = wire__crate__api__kyber__KyberPreKeyRecord_get_key_pair;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPreKeyRecord_get_public_key(that) {
        const ret = wasm.wire__crate__api__kyber__KyberPreKeyRecord_get_public_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPreKeyRecord_get_public_key = wire__crate__api__kyber__KyberPreKeyRecord_get_public_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPreKeyRecord_get_secret_key(that) {
        const ret = wasm.wire__crate__api__kyber__KyberPreKeyRecord_get_secret_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPreKeyRecord_get_secret_key = wire__crate__api__kyber__KyberPreKeyRecord_get_secret_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPreKeyRecord_id(that) {
        const ret = wasm.wire__crate__api__kyber__KyberPreKeyRecord_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPreKeyRecord_id = wire__crate__api__kyber__KyberPreKeyRecord_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPreKeyRecord_serialize(that) {
        const ret = wasm.wire__crate__api__kyber__KyberPreKeyRecord_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPreKeyRecord_serialize = wire__crate__api__kyber__KyberPreKeyRecord_serialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPreKeyRecord_signature(that) {
        const ret = wasm.wire__crate__api__kyber__KyberPreKeyRecord_signature(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPreKeyRecord_signature = wire__crate__api__kyber__KyberPreKeyRecord_signature;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPreKeyRecord_timestamp(that) {
        const ret = wasm.wire__crate__api__kyber__KyberPreKeyRecord_timestamp(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPreKeyRecord_timestamp = wire__crate__api__kyber__KyberPreKeyRecord_timestamp;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPublicKey_clone_key(that) {
        const ret = wasm.wire__crate__api__kyber__KyberPublicKey_clone_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPublicKey_clone_key = wire__crate__api__kyber__KyberPublicKey_clone_key;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPublicKey_deserialize(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__kyber__KyberPublicKey_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPublicKey_deserialize = wire__crate__api__kyber__KyberPublicKey_deserialize;

    /**
     * @param {any} that
     * @param {any} other
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPublicKey_equals(that, other) {
        const ret = wasm.wire__crate__api__kyber__KyberPublicKey_equals(addHeapObject(that), addHeapObject(other));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPublicKey_equals = wire__crate__api__kyber__KyberPublicKey_equals;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberPublicKey_serialize(that) {
        const ret = wasm.wire__crate__api__kyber__KyberPublicKey_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberPublicKey_serialize = wire__crate__api__kyber__KyberPublicKey_serialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberSecretKey_clone_key(that) {
        const ret = wasm.wire__crate__api__kyber__KyberSecretKey_clone_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberSecretKey_clone_key = wire__crate__api__kyber__KyberSecretKey_clone_key;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberSecretKey_deserialize(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__kyber__KyberSecretKey_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberSecretKey_deserialize = wire__crate__api__kyber__KyberSecretKey_deserialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__kyber__KyberSecretKey_serialize(that) {
        const ret = wasm.wire__crate__api__kyber__KyberSecretKey_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__kyber__KyberSecretKey_serialize = wire__crate__api__kyber__KyberSecretKey_serialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__DecryptionErrorMessage_clone_message(that) {
        const ret = wasm.wire__crate__api__message__DecryptionErrorMessage_clone_message(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__DecryptionErrorMessage_clone_message = wire__crate__api__message__DecryptionErrorMessage_clone_message;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__message__DecryptionErrorMessage_deserialize(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__message__DecryptionErrorMessage_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__message__DecryptionErrorMessage_deserialize = wire__crate__api__message__DecryptionErrorMessage_deserialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__DecryptionErrorMessage_device_id(that) {
        const ret = wasm.wire__crate__api__message__DecryptionErrorMessage_device_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__DecryptionErrorMessage_device_id = wire__crate__api__message__DecryptionErrorMessage_device_id;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__message__DecryptionErrorMessage_extract_from_serialized_content(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__message__DecryptionErrorMessage_extract_from_serialized_content(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__message__DecryptionErrorMessage_extract_from_serialized_content = wire__crate__api__message__DecryptionErrorMessage_extract_from_serialized_content;

    /**
     * @param {Uint8Array} original_bytes
     * @param {number} message_type
     * @param {any} timestamp
     * @param {number} original_sender_device_id
     * @returns {any}
     */
    function wire__crate__api__message__DecryptionErrorMessage_for_original_message(original_bytes, message_type, timestamp, original_sender_device_id) {
        const ptr0 = passArray8ToWasm0(original_bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__message__DecryptionErrorMessage_for_original_message(ptr0, len0, message_type, addHeapObject(timestamp), original_sender_device_id);
        return takeObject(ret);
    }
    exports.wire__crate__api__message__DecryptionErrorMessage_for_original_message = wire__crate__api__message__DecryptionErrorMessage_for_original_message;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__DecryptionErrorMessage_ratchet_key(that) {
        const ret = wasm.wire__crate__api__message__DecryptionErrorMessage_ratchet_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__DecryptionErrorMessage_ratchet_key = wire__crate__api__message__DecryptionErrorMessage_ratchet_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__DecryptionErrorMessage_serialize(that) {
        const ret = wasm.wire__crate__api__message__DecryptionErrorMessage_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__DecryptionErrorMessage_serialize = wire__crate__api__message__DecryptionErrorMessage_serialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__DecryptionErrorMessage_timestamp(that) {
        const ret = wasm.wire__crate__api__message__DecryptionErrorMessage_timestamp(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__DecryptionErrorMessage_timestamp = wire__crate__api__message__DecryptionErrorMessage_timestamp;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PlaintextContent_body(that) {
        const ret = wasm.wire__crate__api__message__PlaintextContent_body(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PlaintextContent_body = wire__crate__api__message__PlaintextContent_body;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PlaintextContent_clone_message(that) {
        const ret = wasm.wire__crate__api__message__PlaintextContent_clone_message(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PlaintextContent_clone_message = wire__crate__api__message__PlaintextContent_clone_message;

    /**
     * @param {Uint8Array} data
     * @returns {any}
     */
    function wire__crate__api__message__PlaintextContent_deserialize(data) {
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__message__PlaintextContent_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PlaintextContent_deserialize = wire__crate__api__message__PlaintextContent_deserialize;

    /**
     * @param {any} message
     * @returns {any}
     */
    function wire__crate__api__message__PlaintextContent_from_decryption_error_message(message) {
        const ret = wasm.wire__crate__api__message__PlaintextContent_from_decryption_error_message(addHeapObject(message));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PlaintextContent_from_decryption_error_message = wire__crate__api__message__PlaintextContent_from_decryption_error_message;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PlaintextContent_serialize(that) {
        const ret = wasm.wire__crate__api__message__PlaintextContent_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PlaintextContent_serialize = wire__crate__api__message__PlaintextContent_serialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_base_key(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_base_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_base_key = wire__crate__api__message__PreKeySignalMessage_base_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_clone_message(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_clone_message(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_clone_message = wire__crate__api__message__PreKeySignalMessage_clone_message;

    /**
     * @param {Uint8Array} data
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_deserialize(data) {
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_deserialize = wire__crate__api__message__PreKeySignalMessage_deserialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_identity_key(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_identity_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_identity_key = wire__crate__api__message__PreKeySignalMessage_identity_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_kyber_ciphertext(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_kyber_ciphertext(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_kyber_ciphertext = wire__crate__api__message__PreKeySignalMessage_kyber_ciphertext;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_kyber_pre_key_id(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_kyber_pre_key_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_kyber_pre_key_id = wire__crate__api__message__PreKeySignalMessage_kyber_pre_key_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_message(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_message(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_message = wire__crate__api__message__PreKeySignalMessage_message;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_message_version(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_message_version(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_message_version = wire__crate__api__message__PreKeySignalMessage_message_version;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_pre_key_id(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_pre_key_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_pre_key_id = wire__crate__api__message__PreKeySignalMessage_pre_key_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_registration_id(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_registration_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_registration_id = wire__crate__api__message__PreKeySignalMessage_registration_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_serialize(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_serialize = wire__crate__api__message__PreKeySignalMessage_serialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__PreKeySignalMessage_signed_pre_key_id(that) {
        const ret = wasm.wire__crate__api__message__PreKeySignalMessage_signed_pre_key_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__PreKeySignalMessage_signed_pre_key_id = wire__crate__api__message__PreKeySignalMessage_signed_pre_key_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyDistributionMessage_chain_id(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyDistributionMessage_chain_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyDistributionMessage_chain_id = wire__crate__api__message__SenderKeyDistributionMessage_chain_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyDistributionMessage_clone_message(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyDistributionMessage_clone_message(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyDistributionMessage_clone_message = wire__crate__api__message__SenderKeyDistributionMessage_clone_message;

    /**
     * @param {Uint8Array} data
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyDistributionMessage_deserialize(data) {
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__message__SenderKeyDistributionMessage_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyDistributionMessage_deserialize = wire__crate__api__message__SenderKeyDistributionMessage_deserialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyDistributionMessage_distribution_id(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyDistributionMessage_distribution_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyDistributionMessage_distribution_id = wire__crate__api__message__SenderKeyDistributionMessage_distribution_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyDistributionMessage_iteration(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyDistributionMessage_iteration(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyDistributionMessage_iteration = wire__crate__api__message__SenderKeyDistributionMessage_iteration;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyDistributionMessage_message_version(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyDistributionMessage_message_version(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyDistributionMessage_message_version = wire__crate__api__message__SenderKeyDistributionMessage_message_version;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyDistributionMessage_serialize(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyDistributionMessage_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyDistributionMessage_serialize = wire__crate__api__message__SenderKeyDistributionMessage_serialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyDistributionMessage_signing_key(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyDistributionMessage_signing_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyDistributionMessage_signing_key = wire__crate__api__message__SenderKeyDistributionMessage_signing_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyMessage_chain_id(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyMessage_chain_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyMessage_chain_id = wire__crate__api__message__SenderKeyMessage_chain_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyMessage_ciphertext(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyMessage_ciphertext(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyMessage_ciphertext = wire__crate__api__message__SenderKeyMessage_ciphertext;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyMessage_clone_message(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyMessage_clone_message(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyMessage_clone_message = wire__crate__api__message__SenderKeyMessage_clone_message;

    /**
     * @param {Uint8Array} data
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyMessage_deserialize(data) {
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__message__SenderKeyMessage_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyMessage_deserialize = wire__crate__api__message__SenderKeyMessage_deserialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyMessage_distribution_id(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyMessage_distribution_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyMessage_distribution_id = wire__crate__api__message__SenderKeyMessage_distribution_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyMessage_iteration(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyMessage_iteration(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyMessage_iteration = wire__crate__api__message__SenderKeyMessage_iteration;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyMessage_message_version(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyMessage_message_version(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyMessage_message_version = wire__crate__api__message__SenderKeyMessage_message_version;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyMessage_serialize(that) {
        const ret = wasm.wire__crate__api__message__SenderKeyMessage_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyMessage_serialize = wire__crate__api__message__SenderKeyMessage_serialize;

    /**
     * @param {any} that
     * @param {Uint8Array} signature_key
     * @returns {any}
     */
    function wire__crate__api__message__SenderKeyMessage_verify_signature(that, signature_key) {
        const ptr0 = passArray8ToWasm0(signature_key, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__message__SenderKeyMessage_verify_signature(addHeapObject(that), ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SenderKeyMessage_verify_signature = wire__crate__api__message__SenderKeyMessage_verify_signature;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SignalMessage_body(that) {
        const ret = wasm.wire__crate__api__message__SignalMessage_body(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SignalMessage_body = wire__crate__api__message__SignalMessage_body;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SignalMessage_clone_message(that) {
        const ret = wasm.wire__crate__api__message__SignalMessage_clone_message(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SignalMessage_clone_message = wire__crate__api__message__SignalMessage_clone_message;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SignalMessage_counter(that) {
        const ret = wasm.wire__crate__api__message__SignalMessage_counter(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SignalMessage_counter = wire__crate__api__message__SignalMessage_counter;

    /**
     * @param {Uint8Array} data
     * @returns {any}
     */
    function wire__crate__api__message__SignalMessage_deserialize(data) {
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__message__SignalMessage_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SignalMessage_deserialize = wire__crate__api__message__SignalMessage_deserialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SignalMessage_message_version(that) {
        const ret = wasm.wire__crate__api__message__SignalMessage_message_version(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SignalMessage_message_version = wire__crate__api__message__SignalMessage_message_version;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SignalMessage_pq_ratchet(that) {
        const ret = wasm.wire__crate__api__message__SignalMessage_pq_ratchet(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SignalMessage_pq_ratchet = wire__crate__api__message__SignalMessage_pq_ratchet;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SignalMessage_sender_ratchet_key(that) {
        const ret = wasm.wire__crate__api__message__SignalMessage_sender_ratchet_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SignalMessage_sender_ratchet_key = wire__crate__api__message__SignalMessage_sender_ratchet_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__message__SignalMessage_serialize(that) {
        const ret = wasm.wire__crate__api__message__SignalMessage_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SignalMessage_serialize = wire__crate__api__message__SignalMessage_serialize;

    /**
     * @param {any} that
     * @param {string} sender_address_name
     * @param {number} sender_address_device_id
     * @param {string} recipient_address_name
     * @param {number} recipient_address_device_id
     * @param {Uint8Array} sender_identity_key
     * @param {Uint8Array} receiver_identity_key
     * @param {Uint8Array} mac_key
     * @returns {any}
     */
    function wire__crate__api__message__SignalMessage_verify_mac(that, sender_address_name, sender_address_device_id, recipient_address_name, recipient_address_device_id, sender_identity_key, receiver_identity_key, mac_key) {
        const ptr0 = passStringToWasm0(sender_address_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(recipient_address_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(sender_identity_key, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        const ptr3 = passArray8ToWasm0(receiver_identity_key, wasm.__wbindgen_export);
        const len3 = WASM_VECTOR_LEN;
        const ptr4 = passArray8ToWasm0(mac_key, wasm.__wbindgen_export);
        const len4 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__message__SignalMessage_verify_mac(addHeapObject(that), ptr0, len0, sender_address_device_id, ptr1, len1, recipient_address_device_id, ptr2, len2, ptr3, len3, ptr4, len4);
        return takeObject(ret);
    }
    exports.wire__crate__api__message__SignalMessage_verify_mac = wire__crate__api__message__SignalMessage_verify_mac;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__prekey__PreKeyRecord_deserialize(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__prekey__PreKeyRecord_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__prekey__PreKeyRecord_deserialize = wire__crate__api__prekey__PreKeyRecord_deserialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__prekey__PreKeyRecord_id(that) {
        const ret = wasm.wire__crate__api__prekey__PreKeyRecord_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__prekey__PreKeyRecord_id = wire__crate__api__prekey__PreKeyRecord_id;

    /**
     * @param {number} id
     * @param {any} public_key
     * @param {any} private_key
     * @returns {any}
     */
    function wire__crate__api__prekey__PreKeyRecord_new(id, public_key, private_key) {
        const ret = wasm.wire__crate__api__prekey__PreKeyRecord_new(id, addHeapObject(public_key), addHeapObject(private_key));
        return takeObject(ret);
    }
    exports.wire__crate__api__prekey__PreKeyRecord_new = wire__crate__api__prekey__PreKeyRecord_new;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__prekey__PreKeyRecord_public_key(that) {
        const ret = wasm.wire__crate__api__prekey__PreKeyRecord_public_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__prekey__PreKeyRecord_public_key = wire__crate__api__prekey__PreKeyRecord_public_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__prekey__PreKeyRecord_serialize(that) {
        const ret = wasm.wire__crate__api__prekey__PreKeyRecord_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__prekey__PreKeyRecord_serialize = wire__crate__api__prekey__PreKeyRecord_serialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_content_hint(that) {
        const ret = wasm.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_content_hint(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_content_hint = wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_content_hint;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_contents(that) {
        const ret = wasm.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_contents(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_contents = wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_contents;

    /**
     * @param {Uint8Array} data
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_deserialize(data) {
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_deserialize = wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_deserialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_group_id(that) {
        const ret = wasm.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_group_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_group_id = wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_group_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_message_type(that) {
        const ret = wasm.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_message_type(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_message_type = wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_message_type;

    /**
     * @param {number} message_type
     * @param {Uint8Array} sender_certificate
     * @param {Uint8Array} contents
     * @param {number} content_hint
     * @param {Uint8Array | null} [group_id]
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_new(message_type, sender_certificate, contents, content_hint, group_id) {
        const ptr0 = passArray8ToWasm0(sender_certificate, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(contents, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        var ptr2 = isLikeNone(group_id) ? 0 : passArray8ToWasm0(group_id, wasm.__wbindgen_export);
        var len2 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_new(message_type, ptr0, len0, ptr1, len1, content_hint, ptr2, len2);
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_new = wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_new;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_sender_certificate(that) {
        const ret = wasm.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_sender_certificate(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_sender_certificate = wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_sender_certificate;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_serialize(that) {
        const ret = wasm.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_serialize = wire__crate__api__sealed_sender__UnidentifiedSenderMessageContent_serialize;

    /**
     * @param {string} sender_uuid
     * @param {number} sender_device_id
     * @param {Uint8Array} sender_identity_key
     * @param {any} expiration
     * @param {Uint8Array} server_certificate
     * @param {Uint8Array} server_private_key
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__create_sender_certificate(sender_uuid, sender_device_id, sender_identity_key, expiration, server_certificate, server_private_key) {
        const ptr0 = passStringToWasm0(sender_uuid, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(sender_identity_key, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(server_certificate, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        const ptr3 = passArray8ToWasm0(server_private_key, wasm.__wbindgen_export);
        const len3 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__sealed_sender__create_sender_certificate(ptr0, len0, sender_device_id, ptr1, len1, addHeapObject(expiration), ptr2, len2, ptr3, len3);
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__create_sender_certificate = wire__crate__api__sealed_sender__create_sender_certificate;

    /**
     * @param {number} key_id
     * @param {Uint8Array} server_public_key
     * @param {Uint8Array} trust_root_private_key
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__create_server_certificate(key_id, server_public_key, trust_root_private_key) {
        const ptr0 = passArray8ToWasm0(server_public_key, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(trust_root_private_key, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__sealed_sender__create_server_certificate(key_id, ptr0, len0, ptr1, len1);
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__create_server_certificate = wire__crate__api__sealed_sender__create_server_certificate;

    /**
     * @param {any} port_
     * @param {Uint8Array} ciphertext
     * @param {Uint8Array} trust_root
     * @param {any} timestamp
     * @param {string} local_name
     * @param {number} local_device_id
     * @param {any} get_identity_key_pair
     * @param {any} get_local_registration_id
     * @param {any} get_identity
     */
    function wire__crate__api__sealed_sender__sealed_sender_decrypt_to_usmc_with_callbacks(port_, ciphertext, trust_root, timestamp, local_name, local_device_id, get_identity_key_pair, get_local_registration_id, get_identity) {
        const ptr0 = passArray8ToWasm0(ciphertext, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(trust_root, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(local_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len2 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__sealed_sender__sealed_sender_decrypt_to_usmc_with_callbacks(addHeapObject(port_), ptr0, len0, ptr1, len1, addHeapObject(timestamp), ptr2, len2, local_device_id, addHeapObject(get_identity_key_pair), addHeapObject(get_local_registration_id), addHeapObject(get_identity));
    }
    exports.wire__crate__api__sealed_sender__sealed_sender_decrypt_to_usmc_with_callbacks = wire__crate__api__sealed_sender__sealed_sender_decrypt_to_usmc_with_callbacks;

    /**
     * @param {any} port_
     * @param {Uint8Array} ciphertext
     * @param {Uint8Array} trust_root
     * @param {any} timestamp
     * @param {string} local_name
     * @param {number} local_device_id
     * @param {any} load_session
     * @param {any} store_session
     * @param {any} get_identity_key_pair
     * @param {any} get_local_registration_id
     * @param {any} save_identity
     * @param {any} load_signed_pre_key
     * @param {any} load_pre_key
     * @param {any} remove_pre_key
     * @param {any} load_kyber_pre_key
     * @param {any} mark_kyber_pre_key_used
     * @param {any} get_identity
     */
    function wire__crate__api__sealed_sender__sealed_sender_decrypt_with_callbacks(port_, ciphertext, trust_root, timestamp, local_name, local_device_id, load_session, store_session, get_identity_key_pair, get_local_registration_id, save_identity, load_signed_pre_key, load_pre_key, remove_pre_key, load_kyber_pre_key, mark_kyber_pre_key_used, get_identity) {
        const ptr0 = passArray8ToWasm0(ciphertext, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(trust_root, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passStringToWasm0(local_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len2 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__sealed_sender__sealed_sender_decrypt_with_callbacks(addHeapObject(port_), ptr0, len0, ptr1, len1, addHeapObject(timestamp), ptr2, len2, local_device_id, addHeapObject(load_session), addHeapObject(store_session), addHeapObject(get_identity_key_pair), addHeapObject(get_local_registration_id), addHeapObject(save_identity), addHeapObject(load_signed_pre_key), addHeapObject(load_pre_key), addHeapObject(remove_pre_key), addHeapObject(load_kyber_pre_key), addHeapObject(mark_kyber_pre_key_used), addHeapObject(get_identity));
    }
    exports.wire__crate__api__sealed_sender__sealed_sender_decrypt_with_callbacks = wire__crate__api__sealed_sender__sealed_sender_decrypt_with_callbacks;

    /**
     * @param {any} port_
     * @param {string} recipient_name
     * @param {number} recipient_device_id
     * @param {Uint8Array} usmc
     * @param {any} get_identity_key_pair
     * @param {any} get_local_registration_id
     * @param {any} get_identity
     */
    function wire__crate__api__sealed_sender__sealed_sender_encrypt_from_usmc_with_callbacks(port_, recipient_name, recipient_device_id, usmc, get_identity_key_pair, get_local_registration_id, get_identity) {
        const ptr0 = passStringToWasm0(recipient_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(usmc, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__sealed_sender__sealed_sender_encrypt_from_usmc_with_callbacks(addHeapObject(port_), ptr0, len0, recipient_device_id, ptr1, len1, addHeapObject(get_identity_key_pair), addHeapObject(get_local_registration_id), addHeapObject(get_identity));
    }
    exports.wire__crate__api__sealed_sender__sealed_sender_encrypt_from_usmc_with_callbacks = wire__crate__api__sealed_sender__sealed_sender_encrypt_from_usmc_with_callbacks;

    /**
     * @param {any} port_
     * @param {string} recipient_name
     * @param {number} recipient_device_id
     * @param {Uint8Array} plaintext
     * @param {Uint8Array} sender_certificate
     * @param {any} load_session
     * @param {any} store_session
     * @param {any} get_identity_key_pair
     * @param {any} get_local_registration_id
     * @param {any} save_identity
     * @param {any} get_identity
     */
    function wire__crate__api__sealed_sender__sealed_sender_encrypt_with_callbacks(port_, recipient_name, recipient_device_id, plaintext, sender_certificate, load_session, store_session, get_identity_key_pair, get_local_registration_id, save_identity, get_identity) {
        const ptr0 = passStringToWasm0(recipient_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(plaintext, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(sender_certificate, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__sealed_sender__sealed_sender_encrypt_with_callbacks(addHeapObject(port_), ptr0, len0, recipient_device_id, ptr1, len1, ptr2, len2, addHeapObject(load_session), addHeapObject(store_session), addHeapObject(get_identity_key_pair), addHeapObject(get_local_registration_id), addHeapObject(save_identity), addHeapObject(get_identity));
    }
    exports.wire__crate__api__sealed_sender__sealed_sender_encrypt_with_callbacks = wire__crate__api__sealed_sender__sealed_sender_encrypt_with_callbacks;

    /**
     * @param {any} port_
     * @param {any} destinations
     * @param {any} excluded_recipients
     * @param {Uint8Array} usmc
     * @param {any} get_identity_key_pair
     * @param {any} get_local_registration_id
     * @param {any} get_identity
     */
    function wire__crate__api__sealed_sender__sealed_sender_multi_recipient_encrypt_with_callbacks(port_, destinations, excluded_recipients, usmc, get_identity_key_pair, get_local_registration_id, get_identity) {
        const ptr0 = passArray8ToWasm0(usmc, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__sealed_sender__sealed_sender_multi_recipient_encrypt_with_callbacks(addHeapObject(port_), addHeapObject(destinations), addHeapObject(excluded_recipients), ptr0, len0, addHeapObject(get_identity_key_pair), addHeapObject(get_local_registration_id), addHeapObject(get_identity));
    }
    exports.wire__crate__api__sealed_sender__sealed_sender_multi_recipient_encrypt_with_callbacks = wire__crate__api__sealed_sender__sealed_sender_multi_recipient_encrypt_with_callbacks;

    /**
     * @param {any} port_
     * @param {Uint8Array} data
     */
    function wire__crate__api__sealed_sender__sealed_sender_v2_parse_sent_message(port_, data) {
        const ptr0 = passArray8ToWasm0(data, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__sealed_sender__sealed_sender_v2_parse_sent_message(addHeapObject(port_), ptr0, len0);
    }
    exports.wire__crate__api__sealed_sender__sealed_sender_v2_parse_sent_message = wire__crate__api__sealed_sender__sealed_sender_v2_parse_sent_message;

    /**
     * @param {Uint8Array} certificate
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__sender_certificate_get_expiration(certificate) {
        const ptr0 = passArray8ToWasm0(certificate, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__sealed_sender__sender_certificate_get_expiration(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__sender_certificate_get_expiration = wire__crate__api__sealed_sender__sender_certificate_get_expiration;

    /**
     * @param {Uint8Array} certificate
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__sender_certificate_get_key(certificate) {
        const ptr0 = passArray8ToWasm0(certificate, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__sealed_sender__sender_certificate_get_key(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__sender_certificate_get_key = wire__crate__api__sealed_sender__sender_certificate_get_key;

    /**
     * @param {Uint8Array} certificate
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__sender_certificate_get_sender_device_id(certificate) {
        const ptr0 = passArray8ToWasm0(certificate, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__sealed_sender__sender_certificate_get_sender_device_id(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__sender_certificate_get_sender_device_id = wire__crate__api__sealed_sender__sender_certificate_get_sender_device_id;

    /**
     * @param {Uint8Array} certificate
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__sender_certificate_get_sender_name(certificate) {
        const ptr0 = passArray8ToWasm0(certificate, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__sealed_sender__sender_certificate_get_sender_name(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__sender_certificate_get_sender_name = wire__crate__api__sealed_sender__sender_certificate_get_sender_name;

    /**
     * @param {Uint8Array} certificate
     * @param {Uint8Array} trust_root
     * @param {any} timestamp
     * @returns {any}
     */
    function wire__crate__api__sealed_sender__validate_sender_certificate(certificate, trust_root, timestamp) {
        const ptr0 = passArray8ToWasm0(certificate, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passArray8ToWasm0(trust_root, wasm.__wbindgen_export);
        const len1 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__sealed_sender__validate_sender_certificate(ptr0, len0, ptr1, len1, addHeapObject(timestamp));
        return takeObject(ret);
    }
    exports.wire__crate__api__sealed_sender__validate_sender_certificate = wire__crate__api__sealed_sender__validate_sender_certificate;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__session__SessionRecord_archive_current_state(that) {
        const ret = wasm.wire__crate__api__session__SessionRecord_archive_current_state(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__session__SessionRecord_archive_current_state = wire__crate__api__session__SessionRecord_archive_current_state;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__session__SessionRecord_clone_record(that) {
        const ret = wasm.wire__crate__api__session__SessionRecord_clone_record(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__session__SessionRecord_clone_record = wire__crate__api__session__SessionRecord_clone_record;

    /**
     * @param {any} that
     * @param {any} key
     * @returns {any}
     */
    function wire__crate__api__session__SessionRecord_current_ratchet_key_matches(that, key) {
        const ret = wasm.wire__crate__api__session__SessionRecord_current_ratchet_key_matches(addHeapObject(that), addHeapObject(key));
        return takeObject(ret);
    }
    exports.wire__crate__api__session__SessionRecord_current_ratchet_key_matches = wire__crate__api__session__SessionRecord_current_ratchet_key_matches;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__session__SessionRecord_deserialize(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__session__SessionRecord_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__session__SessionRecord_deserialize = wire__crate__api__session__SessionRecord_deserialize;

    /**
     * @param {any} that
     * @param {any} now_millis
     * @returns {any}
     */
    function wire__crate__api__session__SessionRecord_has_usable_sender_chain(that, now_millis) {
        const ret = wasm.wire__crate__api__session__SessionRecord_has_usable_sender_chain(addHeapObject(that), addHeapObject(now_millis));
        return takeObject(ret);
    }
    exports.wire__crate__api__session__SessionRecord_has_usable_sender_chain = wire__crate__api__session__SessionRecord_has_usable_sender_chain;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__session__SessionRecord_local_registration_id(that) {
        const ret = wasm.wire__crate__api__session__SessionRecord_local_registration_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__session__SessionRecord_local_registration_id = wire__crate__api__session__SessionRecord_local_registration_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__session__SessionRecord_remote_registration_id(that) {
        const ret = wasm.wire__crate__api__session__SessionRecord_remote_registration_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__session__SessionRecord_remote_registration_id = wire__crate__api__session__SessionRecord_remote_registration_id;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__session__SessionRecord_serialize(that) {
        const ret = wasm.wire__crate__api__session__SessionRecord_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__session__SessionRecord_serialize = wire__crate__api__session__SessionRecord_serialize;

    /**
     * @param {any} port_
     * @param {string} remote_name
     * @param {number} remote_device_id
     * @param {string} local_name
     * @param {number} local_device_id
     * @param {any} bundle
     * @param {any} load_session
     * @param {any} store_session
     * @param {any} get_identity_key_pair
     * @param {any} get_local_registration_id
     * @param {any} save_identity
     * @param {any} get_identity
     */
    function wire__crate__api__session_builder__process_prekey_bundle_with_callbacks(port_, remote_name, remote_device_id, local_name, local_device_id, bundle, load_session, store_session, get_identity_key_pair, get_local_registration_id, save_identity, get_identity) {
        const ptr0 = passStringToWasm0(remote_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(local_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len1 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__session_builder__process_prekey_bundle_with_callbacks(addHeapObject(port_), ptr0, len0, remote_device_id, ptr1, len1, local_device_id, addHeapObject(bundle), addHeapObject(load_session), addHeapObject(store_session), addHeapObject(get_identity_key_pair), addHeapObject(get_local_registration_id), addHeapObject(save_identity), addHeapObject(get_identity));
    }
    exports.wire__crate__api__session_builder__process_prekey_bundle_with_callbacks = wire__crate__api__session_builder__process_prekey_bundle_with_callbacks;

    /**
     * @param {Uint8Array} message
     * @returns {any}
     */
    function wire__crate__api__session_cipher__extract_prekey_message_ids(message) {
        const ptr0 = passArray8ToWasm0(message, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__session_cipher__extract_prekey_message_ids(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__session_cipher__extract_prekey_message_ids = wire__crate__api__session_cipher__extract_prekey_message_ids;

    /**
     * @param {any} port_
     * @param {string} remote_name
     * @param {number} remote_device_id
     * @param {string} local_name
     * @param {number} local_device_id
     * @param {Uint8Array} ciphertext
     * @param {any} load_session
     * @param {any} store_session
     * @param {any} get_identity_key_pair
     * @param {any} get_local_registration_id
     * @param {any} save_identity
     * @param {any} load_signed_pre_key
     * @param {any} load_pre_key
     * @param {any} remove_pre_key
     * @param {any} load_kyber_pre_key
     * @param {any} mark_kyber_pre_key_used
     * @param {any} get_identity
     */
    function wire__crate__api__session_cipher__message_decrypt_prekey_with_callbacks(port_, remote_name, remote_device_id, local_name, local_device_id, ciphertext, load_session, store_session, get_identity_key_pair, get_local_registration_id, save_identity, load_signed_pre_key, load_pre_key, remove_pre_key, load_kyber_pre_key, mark_kyber_pre_key_used, get_identity) {
        const ptr0 = passStringToWasm0(remote_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(local_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(ciphertext, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__session_cipher__message_decrypt_prekey_with_callbacks(addHeapObject(port_), ptr0, len0, remote_device_id, ptr1, len1, local_device_id, ptr2, len2, addHeapObject(load_session), addHeapObject(store_session), addHeapObject(get_identity_key_pair), addHeapObject(get_local_registration_id), addHeapObject(save_identity), addHeapObject(load_signed_pre_key), addHeapObject(load_pre_key), addHeapObject(remove_pre_key), addHeapObject(load_kyber_pre_key), addHeapObject(mark_kyber_pre_key_used), addHeapObject(get_identity));
    }
    exports.wire__crate__api__session_cipher__message_decrypt_prekey_with_callbacks = wire__crate__api__session_cipher__message_decrypt_prekey_with_callbacks;

    /**
     * @param {any} port_
     * @param {string} remote_name
     * @param {number} remote_device_id
     * @param {string} local_name
     * @param {number} local_device_id
     * @param {Uint8Array} ciphertext
     * @param {any} load_session
     * @param {any} store_session
     * @param {any} get_identity_key_pair
     * @param {any} get_local_registration_id
     * @param {any} save_identity
     * @param {any} get_identity
     */
    function wire__crate__api__session_cipher__message_decrypt_signal_with_callbacks(port_, remote_name, remote_device_id, local_name, local_device_id, ciphertext, load_session, store_session, get_identity_key_pair, get_local_registration_id, save_identity, get_identity) {
        const ptr0 = passStringToWasm0(remote_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(local_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(ciphertext, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__session_cipher__message_decrypt_signal_with_callbacks(addHeapObject(port_), ptr0, len0, remote_device_id, ptr1, len1, local_device_id, ptr2, len2, addHeapObject(load_session), addHeapObject(store_session), addHeapObject(get_identity_key_pair), addHeapObject(get_local_registration_id), addHeapObject(save_identity), addHeapObject(get_identity));
    }
    exports.wire__crate__api__session_cipher__message_decrypt_signal_with_callbacks = wire__crate__api__session_cipher__message_decrypt_signal_with_callbacks;

    /**
     * @param {any} port_
     * @param {string} remote_name
     * @param {number} remote_device_id
     * @param {string} local_name
     * @param {number} local_device_id
     * @param {Uint8Array} plaintext
     * @param {any} load_session
     * @param {any} store_session
     * @param {any} get_identity_key_pair
     * @param {any} get_local_registration_id
     * @param {any} save_identity
     * @param {any} get_identity
     */
    function wire__crate__api__session_cipher__message_encrypt_with_callbacks(port_, remote_name, remote_device_id, local_name, local_device_id, plaintext, load_session, store_session, get_identity_key_pair, get_local_registration_id, save_identity, get_identity) {
        const ptr0 = passStringToWasm0(remote_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len0 = WASM_VECTOR_LEN;
        const ptr1 = passStringToWasm0(local_name, wasm.__wbindgen_export, wasm.__wbindgen_export2);
        const len1 = WASM_VECTOR_LEN;
        const ptr2 = passArray8ToWasm0(plaintext, wasm.__wbindgen_export);
        const len2 = WASM_VECTOR_LEN;
        wasm.wire__crate__api__session_cipher__message_encrypt_with_callbacks(addHeapObject(port_), ptr0, len0, remote_device_id, ptr1, len1, local_device_id, ptr2, len2, addHeapObject(load_session), addHeapObject(store_session), addHeapObject(get_identity_key_pair), addHeapObject(get_local_registration_id), addHeapObject(save_identity), addHeapObject(get_identity));
    }
    exports.wire__crate__api__session_cipher__message_encrypt_with_callbacks = wire__crate__api__session_cipher__message_encrypt_with_callbacks;

    /**
     * @param {Uint8Array} bytes
     * @returns {any}
     */
    function wire__crate__api__signed_prekey__SignedPreKeyRecord_deserialize(bytes) {
        const ptr0 = passArray8ToWasm0(bytes, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__signed_prekey__SignedPreKeyRecord_deserialize(ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__signed_prekey__SignedPreKeyRecord_deserialize = wire__crate__api__signed_prekey__SignedPreKeyRecord_deserialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__signed_prekey__SignedPreKeyRecord_id(that) {
        const ret = wasm.wire__crate__api__signed_prekey__SignedPreKeyRecord_id(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__signed_prekey__SignedPreKeyRecord_id = wire__crate__api__signed_prekey__SignedPreKeyRecord_id;

    /**
     * @param {number} id
     * @param {any} timestamp
     * @param {any} public_key
     * @param {any} private_key
     * @param {Uint8Array} signature
     * @returns {any}
     */
    function wire__crate__api__signed_prekey__SignedPreKeyRecord_new(id, timestamp, public_key, private_key, signature) {
        const ptr0 = passArray8ToWasm0(signature, wasm.__wbindgen_export);
        const len0 = WASM_VECTOR_LEN;
        const ret = wasm.wire__crate__api__signed_prekey__SignedPreKeyRecord_new(id, addHeapObject(timestamp), addHeapObject(public_key), addHeapObject(private_key), ptr0, len0);
        return takeObject(ret);
    }
    exports.wire__crate__api__signed_prekey__SignedPreKeyRecord_new = wire__crate__api__signed_prekey__SignedPreKeyRecord_new;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__signed_prekey__SignedPreKeyRecord_public_key(that) {
        const ret = wasm.wire__crate__api__signed_prekey__SignedPreKeyRecord_public_key(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__signed_prekey__SignedPreKeyRecord_public_key = wire__crate__api__signed_prekey__SignedPreKeyRecord_public_key;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__signed_prekey__SignedPreKeyRecord_serialize(that) {
        const ret = wasm.wire__crate__api__signed_prekey__SignedPreKeyRecord_serialize(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__signed_prekey__SignedPreKeyRecord_serialize = wire__crate__api__signed_prekey__SignedPreKeyRecord_serialize;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__signed_prekey__SignedPreKeyRecord_signature(that) {
        const ret = wasm.wire__crate__api__signed_prekey__SignedPreKeyRecord_signature(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__signed_prekey__SignedPreKeyRecord_signature = wire__crate__api__signed_prekey__SignedPreKeyRecord_signature;

    /**
     * @param {any} that
     * @returns {any}
     */
    function wire__crate__api__signed_prekey__SignedPreKeyRecord_timestamp(that) {
        const ret = wasm.wire__crate__api__signed_prekey__SignedPreKeyRecord_timestamp(addHeapObject(that));
        return takeObject(ret);
    }
    exports.wire__crate__api__signed_prekey__SignedPreKeyRecord_timestamp = wire__crate__api__signed_prekey__SignedPreKeyRecord_timestamp;
    function __wbg_get_imports() {
        const import0 = {
            __proto__: null,
            __wbg_Number_14af1003b8dd5ead: function(arg0) {
                const ret = Number(getObject(arg0));
                return ret;
            },
            __wbg___wbindgen_bigint_get_as_i64_a2383202b9353e4c: function(arg0, arg1) {
                const v = getObject(arg1);
                const ret = typeof(v) === 'bigint' ? v : undefined;
                getDataViewMemory0().setBigInt64(arg0 + 8 * 1, isLikeNone(ret) ? BigInt(0) : ret, true);
                getDataViewMemory0().setInt32(arg0 + 4 * 0, !isLikeNone(ret), true);
            },
            __wbg___wbindgen_debug_string_4687d8d8c2017d52: function(arg0, arg1) {
                const ret = debugString(getObject(arg1));
                const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                const len1 = WASM_VECTOR_LEN;
                getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
                getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
            },
            __wbg___wbindgen_is_function_1f9d30630b8b1d3d: function(arg0) {
                const ret = typeof(getObject(arg0)) === 'function';
                return ret;
            },
            __wbg___wbindgen_is_null_e343b7d08827ba72: function(arg0) {
                const ret = getObject(arg0) === null;
                return ret;
            },
            __wbg___wbindgen_is_undefined_8865fb403f8fe9d8: function(arg0) {
                const ret = getObject(arg0) === undefined;
                return ret;
            },
            __wbg___wbindgen_jsval_eq_02babf21faa37971: function(arg0, arg1) {
                const ret = getObject(arg0) === getObject(arg1);
                return ret;
            },
            __wbg___wbindgen_memory_caa4a6165639c8b5: function() {
                const ret = wasm.memory;
                return addHeapObject(ret);
            },
            __wbg___wbindgen_module_7115fb14045f9891: function() {
                const ret = wasmModule;
                return addHeapObject(ret);
            },
            __wbg___wbindgen_number_get_2e0e7dee9f701a71: function(arg0, arg1) {
                const obj = getObject(arg1);
                const ret = typeof(obj) === 'number' ? obj : undefined;
                getDataViewMemory0().setFloat64(arg0 + 8 * 1, isLikeNone(ret) ? 0 : ret, true);
                getDataViewMemory0().setInt32(arg0 + 4 * 0, !isLikeNone(ret), true);
            },
            __wbg___wbindgen_string_get_0380ccaa2f57f0d9: function(arg0, arg1) {
                const obj = getObject(arg1);
                const ret = typeof(obj) === 'string' ? obj : undefined;
                var ptr1 = isLikeNone(ret) ? 0 : passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                var len1 = WASM_VECTOR_LEN;
                getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
                getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
            },
            __wbg___wbindgen_throw_41e9ee4f547fc59a: function(arg0, arg1) {
                throw new Error(getStringFromWasm0(arg0, arg1));
            },
            __wbg__wbg_cb_unref_dcc1a90847f04c41: function(arg0) {
                getObject(arg0)._wbg_cb_unref();
            },
            __wbg_close_baf8ba6c3102ffc3: function() { return handleError(function (arg0) {
                getObject(arg0).close();
            }, arguments); },
            __wbg_createObjectURL_2f3b38279fe61801: function() { return handleError(function (arg0, arg1) {
                const ret = URL.createObjectURL(getObject(arg1));
                const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                const len1 = WASM_VECTOR_LEN;
                getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
                getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
            }, arguments); },
            __wbg_data_522f7abc70721269: function(arg0) {
                const ret = getObject(arg0).data;
                return addHeapObject(ret);
            },
            __wbg_error_757e9472f8410341: function(arg0, arg1) {
                let deferred0_0;
                let deferred0_1;
                try {
                    deferred0_0 = arg0;
                    deferred0_1 = arg1;
                    console.error(getStringFromWasm0(arg0, arg1));
                } finally {
                    wasm.__wbindgen_export4(deferred0_0, deferred0_1, 1);
                }
            },
            __wbg_error_7d496c22586cebef: function(arg0, arg1) {
                console.error(getStringFromWasm0(arg0, arg1));
            },
            __wbg_eval_2f4f6921d1b0da1a: function() { return handleError(function (arg0, arg1) {
                const ret = eval(getStringFromWasm0(arg0, arg1));
                return addHeapObject(ret);
            }, arguments); },
            __wbg_getRandomValues_a608c4436c19407a: function() { return handleError(function (arg0, arg1) {
                globalThis.crypto.getRandomValues(getArrayU8FromWasm0(arg0, arg1));
            }, arguments); },
            __wbg_get_31af05bd4842a84f: function() { return handleError(function (arg0, arg1) {
                const ret = Reflect.get(getObject(arg0), getObject(arg1));
                return addHeapObject(ret);
            }, arguments); },
            __wbg_get_6c896e0571ddae51: function(arg0, arg1) {
                const ret = getObject(arg0)[arg1 >>> 0];
                return addHeapObject(ret);
            },
            __wbg_get_unchecked_288889d017702237: function(arg0, arg1) {
                const ret = getObject(arg0)[arg1 >>> 0];
                return addHeapObject(ret);
            },
            __wbg_instanceof_BroadcastChannel_3fc6e52c3e8617c8: function(arg0) {
                let result;
                try {
                    result = getObject(arg0) instanceof BroadcastChannel;
                } catch (_) {
                    result = false;
                }
                const ret = result;
                return ret;
            },
            __wbg_instanceof_DedicatedWorkerGlobalScope_15b0748d70779242: function(arg0) {
                let result;
                try {
                    result = getObject(arg0) instanceof DedicatedWorkerGlobalScope;
                } catch (_) {
                    result = false;
                }
                const ret = result;
                return ret;
            },
            __wbg_instanceof_ErrorEvent_00c7c57424cd686a: function(arg0) {
                let result;
                try {
                    result = getObject(arg0) instanceof ErrorEvent;
                } catch (_) {
                    result = false;
                }
                const ret = result;
                return ret;
            },
            __wbg_instanceof_MessageEvent_46c3b0b2da4bd1ab: function(arg0) {
                let result;
                try {
                    result = getObject(arg0) instanceof MessageEvent;
                } catch (_) {
                    result = false;
                }
                const ret = result;
                return ret;
            },
            __wbg_isArray_e15a2ff68ffdbef2: function(arg0) {
                const ret = Array.isArray(getObject(arg0));
                return ret;
            },
            __wbg_length_7f3c00c40364105e: function(arg0) {
                const ret = getObject(arg0).length;
                return ret;
            },
            __wbg_length_d4bdea10311bd9cf: function(arg0) {
                const ret = getObject(arg0).length;
                return ret;
            },
            __wbg_message_49f5412048473de5: function(arg0, arg1) {
                const ret = getObject(arg1).message;
                const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                const len1 = WASM_VECTOR_LEN;
                getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
                getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
            },
            __wbg_name_516a28fed7e0c711: function(arg0, arg1) {
                const ret = getObject(arg1).name;
                const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                const len1 = WASM_VECTOR_LEN;
                getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
                getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
            },
            __wbg_new_1dbf7428bba60a42: function(arg0) {
                const ret = new Uint8Array(getObject(arg0));
                return addHeapObject(ret);
            },
            __wbg_new_227d7c05414eb861: function() {
                const ret = new Error();
                return addHeapObject(ret);
            },
            __wbg_new_5fd217af39c6e0ba: function() { return handleError(function (arg0, arg1) {
                const ret = new Worker(getStringFromWasm0(arg0, arg1));
                return addHeapObject(ret);
            }, arguments); },
            __wbg_new_617a8cdb8bb1130e: function() {
                const ret = new Object();
                return addHeapObject(ret);
            },
            __wbg_new_abaf2d49bbf44a41: function() { return handleError(function (arg0, arg1) {
                const ret = new BroadcastChannel(getStringFromWasm0(arg0, arg1));
                return addHeapObject(ret);
            }, arguments); },
            __wbg_new_ee2291f50781bf1d: function() {
                const ret = new Array();
                return addHeapObject(ret);
            },
            __wbg_new_from_slice_9a868026ffa4208a: function(arg0, arg1) {
                const ret = new Uint8Array(getArrayU8FromWasm0(arg0, arg1));
                return addHeapObject(ret);
            },
            __wbg_new_with_blob_sequence_and_options_3a79963672d74e31: function() { return handleError(function (arg0, arg1) {
                const ret = new Blob(getObject(arg0), getObject(arg1));
                return addHeapObject(ret);
            }, arguments); },
            __wbg_now_aa4ccb83129e9e55: function() {
                const ret = Date.now();
                return ret;
            },
            __wbg_of_20798cb14708764f: function(arg0, arg1) {
                const ret = Array.of(getObject(arg0), getObject(arg1));
                return addHeapObject(ret);
            },
            __wbg_postMessage_0bd436bcdd35e6a9: function() { return handleError(function (arg0, arg1) {
                getObject(arg0).postMessage(getObject(arg1));
            }, arguments); },
            __wbg_postMessage_7dd4fec24fe9919c: function() { return handleError(function (arg0, arg1) {
                getObject(arg0).postMessage(getObject(arg1));
            }, arguments); },
            __wbg_postMessage_f6c1b76077eb50d7: function() { return handleError(function (arg0, arg1) {
                getObject(arg0).postMessage(getObject(arg1));
            }, arguments); },
            __wbg_prototypesetcall_bc27214492979395: function(arg0, arg1, arg2) {
                Uint8Array.prototype.set.call(getArrayU8FromWasm0(arg0, arg1), getObject(arg2));
            },
            __wbg_push_2baf45db356cf468: function(arg0, arg1) {
                const ret = getObject(arg0).push(getObject(arg1));
                return ret;
            },
            __wbg_queueMicrotask_9833f9a49df95a49: function(arg0) {
                const ret = getObject(arg0).queueMicrotask;
                return addHeapObject(ret);
            },
            __wbg_queueMicrotask_a72f977e97f23c5f: function(arg0) {
                queueMicrotask(getObject(arg0));
            },
            __wbg_resolve_0076e10020304ede: function(arg0) {
                const ret = Promise.resolve(getObject(arg0));
                return addHeapObject(ret);
            },
            __wbg_set_onerror_215573294997c6ba: function(arg0, arg1) {
                getObject(arg0).onerror = getObject(arg1);
            },
            __wbg_set_onmessage_2f9c1243dc2af4ec: function(arg0, arg1) {
                getObject(arg0).onmessage = getObject(arg1);
            },
            __wbg_set_type_dcf75b2afa60c694: function(arg0, arg1, arg2) {
                getObject(arg0).type = getStringFromWasm0(arg1, arg2);
            },
            __wbg_stack_3b0d974bbf31e44f: function(arg0, arg1) {
                const ret = getObject(arg1).stack;
                const ptr1 = passStringToWasm0(ret, wasm.__wbindgen_export, wasm.__wbindgen_export2);
                const len1 = WASM_VECTOR_LEN;
                getDataViewMemory0().setInt32(arg0 + 4 * 1, len1, true);
                getDataViewMemory0().setInt32(arg0 + 4 * 0, ptr1, true);
            },
            __wbg_static_accessor_GLOBAL_266715b9d96ba635: function() {
                const ret = typeof global === 'undefined' ? null : global;
                return isLikeNone(ret) ? 0 : addHeapObject(ret);
            },
            __wbg_static_accessor_GLOBAL_THIS_10fb7dc1ae063179: function() {
                const ret = typeof globalThis === 'undefined' ? null : globalThis;
                return isLikeNone(ret) ? 0 : addHeapObject(ret);
            },
            __wbg_static_accessor_SELF_0b583911f537483a: function() {
                const ret = typeof self === 'undefined' ? null : self;
                return isLikeNone(ret) ? 0 : addHeapObject(ret);
            },
            __wbg_static_accessor_WINDOW_d7f903d1508cbdc4: function() {
                const ret = typeof window === 'undefined' ? null : window;
                return isLikeNone(ret) ? 0 : addHeapObject(ret);
            },
            __wbg_then_e71170d78fcf8954: function(arg0, arg1) {
                const ret = getObject(arg0).then(getObject(arg1));
                return addHeapObject(ret);
            },
            __wbindgen_generic_0000000000000001: function(arg0, arg1) {
                // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [Externref], shim_idx: 485, ret: Result(Unit), inner_ret: Some(Result(Unit)) }, mutable: true }) -> Externref`.
                const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_7114);
                return addHeapObject(ret);
            },
            __wbindgen_generic_0000000000000002: function(arg0, arg1) {
                // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [NamedExternref("Event")], shim_idx: 419, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
                const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_5350);
                return addHeapObject(ret);
            },
            __wbindgen_generic_0000000000000003: function(arg0, arg1) {
                // Cast intrinsic for `Closure(Closure { owned: true, function: Function { arguments: [], shim_idx: 418, ret: Unit, inner_ret: Some(Unit) }, mutable: true }) -> Externref`.
                const ret = makeMutClosure(arg0, arg1, __wasm_bindgen_func_elem_5349);
                return addHeapObject(ret);
            },
            __wbindgen_generic_0000000000000004: function(arg0) {
                // Cast intrinsic for `F64 -> Externref`.
                const ret = arg0;
                return addHeapObject(ret);
            },
            __wbindgen_generic_0000000000000005: function(arg0, arg1) {
                // Cast intrinsic for `Ref(String) -> Externref`.
                const ret = getStringFromWasm0(arg0, arg1);
                return addHeapObject(ret);
            },
            __wbindgen_generic_0000000000000006: function(arg0) {
                // Cast intrinsic for `U64 -> Externref`.
                const ret = BigInt.asUintN(64, arg0);
                return addHeapObject(ret);
            },
            __wbindgen_object_clone_ref: function(arg0) {
                const ret = getObject(arg0);
                return addHeapObject(ret);
            },
            __wbindgen_object_drop_ref: function(arg0) {
                takeObject(arg0);
            },
        };
        return {
            __proto__: null,
            "./libsignal_frb_bg.js": import0,
        };
    }

    function __wasm_bindgen_func_elem_5349(arg0, arg1) {
        wasm.__wasm_bindgen_func_elem_5349(arg0, arg1);
    }

    function __wasm_bindgen_func_elem_5350(arg0, arg1, arg2) {
        wasm.__wasm_bindgen_func_elem_5350(arg0, arg1, addHeapObject(arg2));
    }

    function __wasm_bindgen_func_elem_7114(arg0, arg1, arg2) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16);
            wasm.__wasm_bindgen_func_elem_7114(retptr, arg0, arg1, addHeapObject(arg2));
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            if (r1) {
                throw takeObject(r0);
            }
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }

    const WorkerPoolFinalization = (typeof FinalizationRegistry === 'undefined')
        ? { register: () => {}, unregister: () => {} }
        : new FinalizationRegistry(ptr => wasm.__wbg_workerpool_free(ptr, 1));

    function addHeapObject(obj) {
        if (heap_next === heap.length) heap.push(heap.length + 1);
        const idx = heap_next;
        heap_next = heap[idx];

        heap[idx] = obj;
        return idx;
    }

    const CLOSURE_DTORS = (typeof FinalizationRegistry === 'undefined')
        ? { register: () => {}, unregister: () => {} }
        : new FinalizationRegistry(state => wasm.__wbindgen_export5(state.a, state.b));

    function debugString(val) {
        // primitive types
        const type = typeof val;
        if (type == 'number' || type == 'boolean' || val == null) {
            return  `${val}`;
        }
        if (type == 'string') {
            return `"${val}"`;
        }
        if (type == 'symbol') {
            const description = val.description;
            if (description == null) {
                return 'Symbol';
            } else {
                return `Symbol(${description})`;
            }
        }
        if (type == 'function') {
            const name = val.name;
            if (typeof name == 'string' && name.length > 0) {
                return `Function(${name})`;
            } else {
                return 'Function';
            }
        }
        // objects
        if (Array.isArray(val)) {
            const length = val.length;
            let debug = '[';
            if (length > 0) {
                debug += debugString(val[0]);
            }
            for(let i = 1; i < length; i++) {
                debug += ', ' + debugString(val[i]);
            }
            debug += ']';
            return debug;
        }
        // Test for built-in
        const builtInMatches = /\[object ([^\]]+)\]/.exec(toString.call(val));
        let className;
        if (builtInMatches && builtInMatches.length > 1) {
            className = builtInMatches[1];
        } else {
            // Failed to match the standard '[object ClassName]'
            return toString.call(val);
        }
        if (className == 'Object') {
            // we're a user defined class or Object
            // JSON.stringify avoids problems with cycles, and is generally much
            // easier than looping through ownProperties of `val`.
            try {
                return 'Object(' + JSON.stringify(val) + ')';
            } catch (_) {
                return 'Object';
            }
        }
        // errors
        if (val instanceof Error) {
            return `${val.name}: ${val.message}\n${val.stack}`;
        }
        // TODO we could test for more things here, like `Set`s and `Map`s.
        return className;
    }

    function dropObject(idx) {
        if (idx < 1028) return;
        heap[idx] = heap_next;
        heap_next = idx;
    }

    function getArrayU8FromWasm0(ptr, len) {
        ptr = ptr >>> 0;
        return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
    }

    let cachedDataViewMemory0 = null;
    function getDataViewMemory0() {
        if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
            cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
        }
        return cachedDataViewMemory0;
    }

    function getStringFromWasm0(ptr, len) {
        return decodeText(ptr >>> 0, len);
    }

    let cachedUint8ArrayMemory0 = null;
    function getUint8ArrayMemory0() {
        if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
            cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
        }
        return cachedUint8ArrayMemory0;
    }

    function getObject(idx) { return heap[idx]; }

    function handleError(f, args) {
        try {
            return f.apply(this, args);
        } catch (e) {
            wasm.__wbindgen_export3(addHeapObject(e));
        }
    }

    let heap = new Array(1024).fill(undefined);
    heap.push(undefined, null, true, false);

    let heap_next = heap.length;

    function isLikeNone(x) {
        return x === undefined || x === null;
    }

    function makeMutClosure(arg0, arg1, f) {
        const state = { a: arg0, b: arg1, cnt: 1 };
        const real = (...args) => {

            // First up with a closure we increment the internal reference
            // count. This ensures that the Rust closure environment won't
            // be deallocated while we're invoking it.
            state.cnt++;
            const a = state.a;
            state.a = 0;
            try {
                return f(a, state.b, ...args);
            } finally {
                state.a = a;
                real._wbg_cb_unref();
            }
        };
        real._wbg_cb_unref = () => {
            if (--state.cnt === 0) {
                wasm.__wbindgen_export5(state.a, state.b);
                state.a = 0;
                CLOSURE_DTORS.unregister(state);
            }
        };
        CLOSURE_DTORS.register(real, state, state);
        return real;
    }

    function passArray8ToWasm0(arg, malloc) {
        const ptr = malloc(arg.length * 1, 1) >>> 0;
        getUint8ArrayMemory0().set(arg, ptr / 1);
        WASM_VECTOR_LEN = arg.length;
        return ptr;
    }

    function passArrayJsValueToWasm0(array, malloc) {
        const ptr = malloc(array.length * 4, 4) >>> 0;
        const mem = getDataViewMemory0();
        for (let i = 0; i < array.length; i++) {
            mem.setUint32(ptr + 4 * i, addHeapObject(array[i]), true);
        }
        WASM_VECTOR_LEN = array.length;
        return ptr;
    }

    function passStringToWasm0(arg, malloc, realloc) {
        if (realloc === undefined) {
            const buf = cachedTextEncoder.encode(arg);
            const ptr = malloc(buf.length, 1) >>> 0;
            getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
            WASM_VECTOR_LEN = buf.length;
            return ptr;
        }

        let len = arg.length;
        let ptr = malloc(len, 1) >>> 0;

        const mem = getUint8ArrayMemory0();

        let offset = 0;

        for (; offset < len; offset++) {
            const code = arg.charCodeAt(offset);
            if (code > 0x7F) break;
            mem[ptr + offset] = code;
        }
        if (offset !== len) {
            if (offset !== 0) {
                arg = arg.slice(offset);
            }
            ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
            const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
            const ret = cachedTextEncoder.encodeInto(arg, view);

            offset += ret.written;
            ptr = realloc(ptr, len, offset, 1) >>> 0;
        }

        WASM_VECTOR_LEN = offset;
        return ptr;
    }

    function takeObject(idx) {
        const ret = getObject(idx);
        dropObject(idx);
        return ret;
    }

    let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true, fatal: true });
    cachedTextDecoder.decode();
    function decodeText(ptr, len) {
        return cachedTextDecoder.decode(getUint8ArrayMemory0().subarray(ptr, ptr + len));
    }

    const cachedTextEncoder = new TextEncoder();

    if (!('encodeInto' in cachedTextEncoder)) {
        cachedTextEncoder.encodeInto = function (arg, view) {
            const buf = cachedTextEncoder.encode(arg);
            view.set(buf);
            return {
                read: arg.length,
                written: buf.length
            };
        };
    }

    let WASM_VECTOR_LEN = 0;

    let wasmModule, wasmInstance, wasm;
    function __wbg_finalize_init(instance, module) {
        wasmInstance = instance;
        wasm = instance.exports;
        wasmModule = module;
        cachedDataViewMemory0 = null;
        cachedUint8ArrayMemory0 = null;
        wasm.__wbindgen_start();
        return wasm;
    }

    async function __wbg_load(module, imports) {
        if (typeof Response === 'function' && module instanceof Response) {
            if (!module.ok) {
                throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
            }

            if (typeof WebAssembly.instantiateStreaming === 'function') {
                try {
                    return await WebAssembly.instantiateStreaming(module, imports);
                } catch (e) {
                    const validResponse = expectedResponseType(module.type);

                    if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                        console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                    } else { throw e; }
                }
            }

            const bytes = await module.arrayBuffer();
            return await WebAssembly.instantiate(bytes, imports);
        } else {
            const instance = await WebAssembly.instantiate(module, imports);

            if (instance instanceof WebAssembly.Instance) {
                return { instance, module };
            } else {
                return instance;
            }
        }

        function expectedResponseType(type) {
            switch (type) {
                case 'basic': case 'cors': case 'default': return true;
            }
            return false;
        }
    }

    function initSync(module) {
        if (wasm !== undefined) return wasm;


        if (module !== undefined) {
            if (Object.getPrototypeOf(module) === Object.prototype) {
                ({module} = module)
            } else {
                console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
            }
        }

        const imports = __wbg_get_imports();
        if (!(module instanceof WebAssembly.Module)) {
            module = new WebAssembly.Module(module);
        }
        const instance = new WebAssembly.Instance(module, imports);
        return __wbg_finalize_init(instance, module);
    }

    async function __wbg_init(module_or_path) {
        if (wasm !== undefined) return wasm;


        if (module_or_path !== undefined) {
            if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
                ({module_or_path} = module_or_path)
            } else {
                console.warn('using deprecated parameters for the initialization function; pass a single object instead')
            }
        }

        if (module_or_path === undefined && script_src !== undefined) {
            module_or_path = script_src.replace(/\.js$/, "_bg.wasm");
        }
        const imports = __wbg_get_imports();

        if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
            module_or_path = fetch(module_or_path);
        }

        const { instance, module } = await __wbg_load(await module_or_path, imports);

        return __wbg_finalize_init(instance, module);
    }

    return Object.assign(__wbg_init, { initSync }, exports);
})({ __proto__: null });
