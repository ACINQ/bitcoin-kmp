/*
 * Copyright 2020 ACINQ SAS
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package fr.acinq.bitcoin

import fr.acinq.bitcoin.BtcSerializer.Companion.writeScript
import fr.acinq.bitcoin.BtcSerializer.Companion.writeUInt32
import fr.acinq.bitcoin.BtcSerializer.Companion.writeUInt64
import fr.acinq.bitcoin.Protocol.PROTOCOL_VERSION
import fr.acinq.bitcoin.crypto.Digest
import fr.acinq.bitcoin.io.ByteArrayOutput
import fr.acinq.bitcoin.io.Input
import fr.acinq.bitcoin.io.Output
import fr.acinq.secp256k1.Hex
import fr.acinq.secp256k1.Secp256k1
import kotlin.jvm.JvmField
import kotlin.jvm.JvmStatic

/**
 * This is the double hash of a transaction serialized without witness data.
 * Note that this is confusingly called `txid` in some context (e.g. in lightning messages).
 */
public data class TxHash(@JvmField val value: ByteVector32) {
    public constructor(hash: ByteArray) : this(hash.byteVector32())
    public constructor(hash: String) : this(ByteVector32(hash))
    public constructor(txid: TxId) : this(txid.value.reversed())

    override fun toString(): String = value.toString()
}

/**
 * This contains the same data as [TxHash], but encoded with the opposite endianness.
 * Some explorers and bitcoin RPCs use this encoding for their inputs.
 */
public data class TxId(@JvmField val value: ByteVector32) {
    public constructor(txid: ByteArray) : this(txid.byteVector32())
    public constructor(txid: String) : this(ByteVector32(txid))
    public constructor(hash: TxHash) : this(hash.value.reversed())

    override fun toString(): String = value.toString()
}

/**
 * An OutPoint is a reference to a specific output in a specific transaction.
 *
 * @param hash  sha256(sha256(tx)) where tx is the transaction we want to refer to.
 * @param index index of the output in tx that we want to refer to.
 */
public data class OutPoint(@JvmField val hash: TxHash, @JvmField val index: Long) : BtcSerializable<OutPoint> {
    public constructor(tx: Transaction, index: Long) : this(tx.hash, index)
    public constructor(txid: TxId, index: Long) : this(TxHash(txid), index)

    init {
        // The genesis block contains inputs with index = -1, so we cannot require it to be >= 0
        require(index >= -1)
    }

    @JvmField
    public val txid: TxId = TxId(hash)

    public val isCoinbase: Boolean get() = isCoinbase(this)

    public val isNull: Boolean get() = isNull(this)

    override fun toString(): String = "$txid:$index"

    public companion object : BtcSerializer<OutPoint>() {
        @JvmStatic
        override fun read(input: Input, protocolVersion: Long): OutPoint = OutPoint(TxHash(hash(input)), uint32(input).toLong())

        @JvmStatic
        override fun read(input: ByteArray): OutPoint {
            return super.read(input)
        }

        @JvmStatic
        override fun write(message: OutPoint, out: Output, protocolVersion: Long) {
            out.write(message.hash.value)
            writeUInt32(message.index.toUInt(), out)
        }

        @JvmStatic
        override fun write(message: OutPoint): ByteArray {
            return super.write(message)
        }

        @JvmStatic
        public fun isCoinbase(input: OutPoint): Boolean = input.index == 0xffffffffL && input.hash.value == ByteVector32.Zeroes

        @JvmStatic
        public fun isNull(input: OutPoint): Boolean = isCoinbase(input)
    }

    override fun serializer(): BtcSerializer<OutPoint> = OutPoint
}

public data class ScriptWitness(@JvmField val stack: List<ByteVector>) : BtcSerializable<ScriptWitness> {
    public constructor() : this(listOf())

    public fun isNull(): Boolean = stack.isEmpty()

    public fun isNotNull(): Boolean = !isNull()

    public fun push(item: ByteVector): ScriptWitness = this.copy(stack = this.stack + item)

    public fun push(item: ByteArray): ScriptWitness = push(ByteVector(item))

    public fun push(script: List<ScriptElt>): ScriptWitness = push(Script.write(script))

    public fun last(): ByteVector = stack.last()

    @Suppress("PARAMETER_NAME_CHANGED_ON_OVERRIDE")
    public companion object : BtcSerializer<ScriptWitness>() {
        public val empty: ScriptWitness = ScriptWitness(listOf())

        @JvmStatic
        override fun read(input: Input, protocolVersion: Long): ScriptWitness {
            return ScriptWitness(
                readCollection(
                    input,
                    { i, _ -> script(i).byteVector() },
                    null,
                    protocolVersion
                )
            )
        }

        @JvmStatic
        override fun write(t: ScriptWitness, out: Output, protocolVersion: Long) {
            writeCollection(t.stack, out, { b, o, _ -> writeScript(b, o) }, protocolVersion)
        }
    }

    override fun serializer(): BtcSerializer<ScriptWitness> = ScriptWitness
}

/**
 * Transaction input
 *
 * @param outPoint        Previous output transaction reference
 * @param signatureScript Signature script which should match the public key script of the output that we want to spend
 * @param sequence        Transaction version as defined by the sender. Intended for "replacement" of transactions when
 *                        information is updated before inclusion into a block. Repurposed for OP_CSV (see BIPs 68 & 112)
 * @param witness         Transaction witness (i.e. what is in sig script for standard transactions).
 */
public data class TxIn(
    @JvmField val outPoint: OutPoint,
    @JvmField val signatureScript: ByteVector,
    @JvmField val sequence: Long,
    @JvmField val witness: ScriptWitness = ScriptWitness.empty
) : BtcSerializable<TxIn> {

    public constructor(outPoint: OutPoint, signatureScript: ByteArray, sequence: Long) : this(outPoint, signatureScript.byteVector(), sequence)

    public constructor(outPoint: OutPoint, sequence: Long) : this(outPoint, ByteVector.empty, sequence)

    public constructor(outPoint: OutPoint, signatureScript: List<ScriptElt>, sequence: Long) : this(outPoint, Script.write(signatureScript), sequence)

    public val isFinal: Boolean get() = sequence == SEQUENCE_FINAL

    public val hasWitness: Boolean get() = witness.isNotNull()

    public fun updateSignatureScript(signatureScript: ByteVector): TxIn = this.copy(signatureScript = signatureScript)

    public fun updateSignatureScript(signatureScript: ByteArray): TxIn = this.copy(signatureScript = ByteVector(signatureScript))

    public fun updateWitness(witness: ScriptWitness): TxIn = this.copy(witness = witness)

    public fun weight(): Int = weight(this)

    @Suppress("PARAMETER_NAME_CHANGED_ON_OVERRIDE")
    public companion object : BtcSerializer<TxIn>() {
        /* Setting nSequence to this value for every input in a transaction disables nLockTime. */
        public const val SEQUENCE_FINAL: Long = 0xffffffffL

        /* Below flags apply in the context of BIP 68*/
        /* If this flag set, CTxIn::nSequence is NOT interpreted as a relative lock-time. */
        public const val SEQUENCE_LOCKTIME_DISABLE_FLAG: Long = (1L shl 31)

        /* If CTxIn::nSequence encodes a relative lock-time and this flag
         * is set, the relative lock-time has units of 512 seconds,
         * otherwise it specifies blocks with a granularity of 1. */
        public const val SEQUENCE_LOCKTIME_TYPE_FLAG: Long = (1L shl 22)

        /* If CTxIn::nSequence encodes a relative lock-time, this mask is
         * applied to extract that lock-time from the sequence field. */
        public const val SEQUENCE_LOCKTIME_MASK: Long = 0x0000ffffL

        /* In order to use the same number of bits to encode roughly the
         * same wall-clock duration, and because blocks are naturally
         * limited to occur every 600s on average, the minimum granularity
         * for time-based relative lock-time is fixed at 512 seconds.
         * Converting from CTxIn::nSequence to seconds is performed by
         * multiplying by 512 = 2^9, or equivalently shifting up by
         * 9 bits. */
        public const val SEQUENCE_LOCKTIME_GRANULARITY: Long = 9L

        @JvmStatic
        override fun read(input: Input, protocolVersion: Long): TxIn = TxIn(
            outPoint = OutPoint.read(input),
            signatureScript = script(input),
            sequence = uint32(input).toLong()
        )

        @JvmStatic
        override fun write(message: TxIn, out: Output, protocolVersion: Long) {
            OutPoint.write(message.outPoint, out)
            writeScript(message.signatureScript, out)
            writeUInt32(message.sequence.toUInt(), out)
        }

        @JvmStatic
        override fun validate(input: TxIn) {
            require(input.signatureScript.size() <= Script.MAX_SCRIPT_ELEMENT_SIZE) { "signature script is ${input.signatureScript.size()} bytes, limit is $Script.MaxScriptElementSize bytes" }
        }

        @JvmStatic
        public fun coinbase(script: ByteArray): TxIn {
            require(script.size in 2..100) { "coinbase script length must be between 2 and 100" }
            return TxIn(OutPoint(TxHash(ByteArray(32)), 0xffffffffL), script, sequence = 0xffffffffL)
        }

        @JvmStatic
        public fun coinbase(script: List<ScriptElt>): TxIn = coinbase(Script.write(script))

        @JvmStatic
        public fun weight(txIn: TxIn, protocolVersion: Long = PROTOCOL_VERSION): Int {
            // Note that the write function doesn't serialize witness data, so we count it separately.
            val witnessWeight = if (txIn.hasWitness) ScriptWitness.write(txIn.witness, protocolVersion).size else 0
            return 4 * write(txIn).size + witnessWeight
        }
    }

    override fun serializer(): BtcSerializer<TxIn> = TxIn
}

public data class TxOut(@JvmField val amount: Satoshi, @JvmField val publicKeyScript: ByteVector) : BtcSerializable<TxOut> {

    public constructor(amount: Satoshi, publicKeyScript: ByteArray) : this(amount, publicKeyScript.byteVector())

    public constructor(amount: Satoshi, publicKeyScript: List<ScriptElt>) : this(amount, Script.write(publicKeyScript).byteVector())

    public fun updateAmount(newAmount: Satoshi): TxOut = this.copy(amount = newAmount)

    public fun updatePublicKeyScript(input: ByteVector): TxOut = this.copy(publicKeyScript = input)

    public fun updatePublicKeyScript(input: ByteArray): TxOut = updatePublicKeyScript(input.byteVector())

    public fun updatePublicKeyScript(input: List<ScriptElt>): TxOut = updatePublicKeyScript(Script.write(input))

    public fun totalSize(): Int = totalSize(this)

    public fun weight(): Int = weight(this)

    @Suppress("PARAMETER_NAME_CHANGED_ON_OVERRIDE")
    public companion object : BtcSerializer<TxOut>() {
        @JvmStatic
        override fun write(t: TxOut, out: Output, protocolVersion: Long) {
            writeUInt64(t.amount.toLong().toULong(), out)
            writeScript(t.publicKeyScript, out)
        }

        @JvmStatic
        override fun write(message: TxOut): ByteArray {
            return super.write(message)
        }

        @JvmStatic
        override fun read(input: Input, protocolVersion: Long): TxOut =
            TxOut(uint64(input).toLong().toSatoshi(), script(input))

        @JvmStatic
        override fun read(input: ByteArray): TxOut {
            return super.read(input)
        }

        @JvmStatic
        override fun validate(t: TxOut) {
            require(t.amount in Satoshi(0L)..Satoshi.MAX_MONEY) { "invalid txout amount: ${t.amount}" }
            require(t.publicKeyScript.size() < Script.MAX_SCRIPT_ELEMENT_SIZE) { "public key script is ${t.publicKeyScript.size()} bytes, limit is ${Script.MAX_SCRIPT_ELEMENT_SIZE} bytes" }
        }

        @JvmStatic
        public fun totalSize(txOut: TxOut, protocolVersion: Long = PROTOCOL_VERSION): Int = write(txOut, protocolVersion).size

        @JvmStatic
        public fun weight(txOut: TxOut, protocolVersion: Long = PROTOCOL_VERSION): Int = 4 * totalSize(txOut, protocolVersion)
    }

    override fun serializer(): BtcSerializer<TxOut> = TxOut
}

/**
 * Outputs spent by a transaction, in input order. The BIP 341 hashes that commit to all of them
 * are computed at most once, when first needed. Build one and reuse it to sign or verify several inputs.
 */
public class SpentOutputs(outputs: List<TxOut>) {
    public val outputs: List<TxOut> = outputs.toList()
    internal val amountsSha256: ByteArray by lazy { Transaction.amountsSha256(this.outputs) }
    internal val scriptPubkeysSha256: ByteArray by lazy { Transaction.scriptPubkeysSha256(this.outputs) }

    public val size: Int get() = this.outputs.size
    public operator fun get(index: Int): TxOut = this.outputs[index]
}

public data class Transaction(
    @JvmField val version: Long,
    @JvmField val txIn: List<TxIn>,
    @JvmField val txOut: List<TxOut>,
    @JvmField val lockTime: Long
) : BtcSerializable<Transaction> {

    // the following hashes are used in the computation of the hash that is signed when a specific input is signed
    // they are independent of the input being signed and can be computed only once, and only when needed
    // each lazy values adds a memory overhead of a few dozen bytes for the "by lazy" delegate, plus 32 bytes once it has been initialized
    private val hashPrevOut: ByteArray by lazy {
        Crypto.sha256(prevoutsSha256)
    }

    private val hashSequence: ByteArray by lazy {
        Crypto.sha256(sequencesSha256)
    }

    private val hashOutputs: ByteArray by lazy {
        Crypto.sha256(outputsSha256)
    }

    internal val prevoutsSha256: ByteArray by lazy {
        val sha256 = Digest.sha256()
        txIn.forEach {
            val buffer = OutPoint.write(it.outPoint, PROTOCOL_VERSION)
            sha256.update(buffer, 0, buffer.size)
        }
        val result = ByteArray(32)
        sha256.doFinal(result, 0)
        result
    }

    internal val sequencesSha256: ByteArray by lazy {
        val sha256 = Digest.sha256()
        txIn.forEach {
            val buffer = writeUInt32(it.sequence.toUInt())
            sha256.update(buffer, 0, buffer.size)
        }
        val result = ByteArray(32)
        sha256.doFinal(result, 0)
        result
    }

    internal val outputsSha256: ByteArray by lazy {
        val sha256 = Digest.sha256()
        txOut.forEach {
            val buffer = TxOut.write(it, PROTOCOL_VERSION)
            sha256.update(buffer, 0, buffer.size)
        }
        val result = ByteArray(32)
        sha256.doFinal(result, 0)
        result
    }

    public val hasWitness: Boolean get() = txIn.any { it.hasWitness }

    public val hash: TxHash by lazy { TxHash(Crypto.hash256(write(this, SERIALIZE_TRANSACTION_NO_WITNESS))) }

    public val txid: TxId by lazy { TxId(hash) }

    /**
     * @param i         index of the tx input to update
     * @param sigScript new signature script
     * @return a new transaction that is of copy of this one but where the signature script of the ith input has been replaced by sigscript
     */
    public fun updateSigScript(i: Int, sigScript: ByteArray): Transaction {
        return this.copy(txIn = txIn.updated(i, txIn[i].copy(signatureScript = sigScript.byteVector())))
    }

    /**
     * @param i         index of the tx input to update
     * @param sigScript new signature script
     * @return a new transaction that is of copy of this one but where the signature script of the ith input has been replaced by sigscript
     */
    public fun updateSigScript(i: Int, sigScript: List<ScriptElt>): Transaction = updateSigScript(i, Script.write(sigScript))

    public fun updateWitness(i: Int, witness: ScriptWitness): Transaction {
        return this.copy(txIn = txIn.updated(i, txIn[i].copy(witness = witness)))
    }

    public fun updateWitnesses(witnesses: List<ScriptWitness>): Transaction {
        require(witnesses.count() == txIn.count())
        return this.copy(txIn = txIn.zip(witnesses) { input, w -> input.copy(witness = w) })
    }

    public fun updateInputs(inputs: List<TxIn>): Transaction = this.copy(txIn = inputs)

    public fun addInput(input: TxIn): Transaction = this.copy(txIn = this.txIn + input)

    public fun updateOutputs(outputs: List<TxOut>): Transaction = this.copy(txOut = outputs)

    public fun addOutput(output: TxOut): Transaction = this.copy(txOut = this.txOut + output)

    /**
     * @return the total size of the transaction without witness data
     */
    public fun baseSize(protocolVersion: Long): Int = write(this, protocolVersion or SERIALIZE_TRANSACTION_NO_WITNESS).size

    /**
     * @return the total size of the transaction without witness data
     */
    public fun baseSize(): Int = baseSize(PROTOCOL_VERSION)

    /**
     * @return the total size of the transaction with witness data, if any
     */
    public fun totalSize(protocolVersion: Long): Int = write(this, protocolVersion).size

    /**
     * @return the total size of the transaction with witness data, if any
     */
    public fun totalSize(): Int = totalSize(PROTOCOL_VERSION)

    /**
     * @return the weight of the transaction (witness data uses 1 weight unit, while non-witness data uses 4 weight units)
     */
    public fun weight(protocolVersion: Long): Int {
        // Witness data uses 1 weight unit, while non-witness data uses 4 weight units.
        // We thus serialize once with witness data and 3 times without witness data.
        return totalSize(protocolVersion) + 3 * baseSize(protocolVersion)
    }

    public fun weight(): Int = weight(PROTOCOL_VERSION)

    /**
     * @return true if this is coibase transaction
     */
    public fun isCoinbase(): Boolean = txIn.count() == 1 && txIn.first().outPoint.isCoinbase

    internal fun transactionData(inputs: SpentOutputs, sighashType: Int): ByteArray {
        val out = ByteArrayOutput()
        writeUInt32(version.toUInt(), out)
        writeUInt32(lockTime.toUInt(), out)
        val inputType = sighashType and SigHash.SIGHASH_INPUT_MASK
        if (inputType != SigHash.SIGHASH_ANYONECANPAY) {
            out.write(this.prevoutsSha256)
            out.write(inputs.amountsSha256)
            out.write(inputs.scriptPubkeysSha256)
            out.write(this.sequencesSha256)
        }
        val outputType = if (sighashType == SigHash.SIGHASH_DEFAULT) SigHash.SIGHASH_ALL else sighashType and SigHash.SIGHASH_OUTPUT_MASK
        if (outputType == SigHash.SIGHASH_ALL) {
            out.write(this.outputsSha256)
        }
        return out.toByteArray()
    }

    /**
     * prepare a transaction for signing a specific input
     *
     * @param inputIndex           index of the tx input that is being processed
     * @param previousOutputScript public key script of the output claimed by this tx input
     * @param sighashType          signature hash type
     * @return a new transaction with proper inputs and outputs according to SIGHASH_TYPE rules
     */
    public fun prepareForSigning(inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int): Transaction {
        val filteredScript = Script.write(Script.parse(previousOutputScript).filterNot { it == OP_CODESEPARATOR })

        fun removeSignatureScript(txin: TxIn): TxIn = txin.copy(signatureScript = ByteVector.empty)

        fun removeAllSignatureScripts(tx: Transaction): Transaction =
            tx.copy(txIn = tx.txIn.map { removeSignatureScript(it) })

        fun updateSignatureScript(tx: Transaction, index: Int, script: ByteArray): Transaction =
            tx.updateSigScript(index, script)

        fun resetSequence(txins: List<TxIn>, inputIndex: Int): List<TxIn> {
            val result = txins.toMutableList()
            for (i in 0..result.lastIndex) {
                if (i != inputIndex) result[i] = result[i].copy(sequence = 0L)
            }
            return result.toList()
        }

        val tx1 = removeAllSignatureScripts(this)
        val tx2 = updateSignatureScript(tx1, inputIndex, filteredScript)
        val tx3 = when {
            SigHash.isHashNone(sighashType) -> {
                // hash none: remove all outputs
                val inputs = resetSequence(tx2.txIn, inputIndex)
                tx2.copy(txIn = inputs, txOut = listOf())
            }

            SigHash.isHashSingle(sighashType) -> {
                // hash single: remove all outputs but the one that we are trying to claim
                val inputs = resetSequence(tx2.txIn, inputIndex)
                val outputs = mutableListOf<TxOut>()
                for (i in 0..inputIndex) {
                    outputs += if (i == inputIndex) tx2.txOut[inputIndex] else TxOut((-1L).toSatoshi(), ByteArray(0))
                }
                tx2.copy(txIn = inputs, txOut = outputs.toList())
            }

            else -> tx2
        }

        val tx4 = if (SigHash.isAnyoneCanPay(sighashType)) tx3.copy(txIn = listOf(tx3.txIn[inputIndex])) else tx3
        return tx4
    }

    /**
     * hash a tx for signing (pre-segwit)
     *
     * @param inputIndex           index of the tx input that is being processed
     * @param previousOutputScript public key script of the output claimed by this tx input
     * @param sighashType          signature hash type
     * @return a hash which can be used to sign the referenced tx input
     */
    public fun hashForSigning(inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int): ByteArray {
        return if (SigHash.isHashSingle(sighashType) && inputIndex >= txOut.count()) {
            ByteVector32.One.toByteArray()
        } else {
            val txCopy = prepareForSigning(inputIndex, previousOutputScript, sighashType)
            Crypto.hash256(write(txCopy, SERIALIZE_TRANSACTION_NO_WITNESS) + writeUInt32(sighashType.toUInt()))
        }
    }

    /**
     * hash a tx for signing
     *
     * @param inputIndex           index of the tx input that is being processed
     * @param previousOutputScript public key script of the output claimed by this tx input
     * @param sighashType          signature hash type
     * @param amount               amount of the output claimed by this input
     * @return a hash which can be used to sign the referenced tx input
     */
    public fun hashForSigning(inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int, amount: Satoshi, signatureVersion: Int): ByteArray {
        when (signatureVersion) {
            SigVersion.SIGVERSION_WITNESS_V0 -> {
                val hashPrevOut = if (!SigHash.isAnyoneCanPay(sighashType)) {
                    this.hashPrevOut
                } else ByteArray(32)

                val hashSequence = if (!SigHash.isAnyoneCanPay(sighashType) && !SigHash.isHashSingle(sighashType) && !SigHash.isHashNone(sighashType)) {
                    this.hashSequence
                } else ByteArray(32)

                val hashOutputs = if (!SigHash.isHashSingle(sighashType) && !SigHash.isHashNone(sighashType)) {
                    this.hashOutputs
                } else if (SigHash.isHashSingle(sighashType) && inputIndex < txOut.count()) {
                    Crypto.hash256(TxOut.write(txOut[inputIndex], PROTOCOL_VERSION))
                } else ByteArray(32)

                val out = ByteArrayOutput()
                writeUInt32(version.toUInt(), out)
                out.write(hashPrevOut)
                out.write(hashSequence)
                out.write(OutPoint.write(txIn.elementAt(inputIndex).outPoint, PROTOCOL_VERSION))
                writeScript(previousOutputScript, out)
                writeUInt64(amount.toULong(), out)
                writeUInt32(txIn[inputIndex].sequence.toUInt(), out)
                out.write(hashOutputs)
                writeUInt32(lockTime.toUInt(), out)
                writeUInt32(sighashType.toUInt(), out)
                val preimage = out.toByteArray()
                return Crypto.hash256(preimage)
            }

            else -> return hashForSigning(inputIndex, previousOutputScript, sighashType)
        }
    }

    /**
     * hash a tx for signing
     *
     * @param inputIndex           index of the tx input that is being processed
     * @param previousOutputScript public key script of the output claimed by this tx input
     * @param sighashType          signature hash type
     * @param amount               amount of the output claimed by this input
     * @return a hash which can be used to sign the referenced tx input
     */
    public fun hashForSigning(inputIndex: Int, previousOutputScript: List<ScriptElt>, sighashType: Int, amount: Satoshi, signatureVersion: Int): ByteArray =
        hashForSigning(inputIndex, Script.write(previousOutputScript), sighashType, amount, signatureVersion)

    /**
     * sign a tx input
     *
     * @param inputIndex           index of the tx input that is being processed
     * @param previousOutputScript public key script of the output claimed by this tx input
     * @param sighashType          signature hash type, which will be appended to the signature
     * @param amount               amount of the output claimed by this tx input
     * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
     * @param privateKey           private key
     * @return the ECDSA signature (in compact 64 bytes format) of this tx for this specific tx input
     */
    public fun signInputCompact(inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteVector64 {
        val hash = hashForSigning(inputIndex, previousOutputScript, sighashType, amount, signatureVersion)
        val sig = Crypto.sign(hash, privateKey)
        return sig
    }

    /**
     * sign a tx input
     *
     * @param inputIndex           index of the tx input that is being processed
     * @param previousOutputScript public key script of the output claimed by this tx input
     * @param sighashType          signature hash type, which will be appended to the signature
     * @param amount               amount of the output claimed by this tx input
     * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
     * @param privateKey           private key
     * @return the ECDSA signature (in compact 64 bytes format) of this tx for this specific tx input
     */
    public fun signInputCompact(inputIndex: Int, previousOutputScript: ByteVector, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteVector64 =
        signInputCompact(inputIndex, previousOutputScript.toByteArray(), sighashType, amount, signatureVersion, privateKey)

    /**
     * sign a tx input
     *
     * @param inputIndex           index of the tx input that is being processed
     * @param previousOutputScript public key script of the output claimed by this tx input
     * @param sighashType          signature hash type, which will be appended to the signature
     * @param amount               amount of the output claimed by this tx input
     * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
     * @param privateKey           private key
     * @return the ECDSA signature (in compact 64 bytes format) of this tx for this specific tx input
     */
    public fun signInputCompact(inputIndex: Int, previousOutputScript: List<ScriptElt>, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteVector64 =
        signInputCompact(inputIndex, Script.write(previousOutputScript), sighashType, amount, signatureVersion, privateKey)

    /**
     * sign a tx input
     *
     * @param inputIndex           index of the tx input that is being processed
     * @param previousOutputScript public key script of the output claimed by this tx input
     * @param sighashType          signature hash type, which will be appended to the signature
     * @param amount               amount of the output claimed by this tx input
     * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
     * @param privateKey           private key
     * @return the encoded (in DER format followed by sighash byte) ECDSA signature of this tx for this specific tx input
     */
    public fun signInput(inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteArray {
        val sig = signInputCompact(inputIndex, previousOutputScript, sighashType, amount, signatureVersion, privateKey)
        return encodeWitnessEcdsaSig(sig, sighashType)
    }

    public fun signInput(inputIndex: Int, previousOutputScript: ByteVector, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteArray =
        signInput(inputIndex, previousOutputScript.toByteArray(), sighashType, amount, signatureVersion, privateKey)

    /**
     * sign a tx input
     *
     * @param inputIndex           index of the tx input that is being processed
     * @param previousOutputScript public key script of the output claimed by this tx input
     * @param sighashType          signature hash type, which will be appended to the signature
     * @param amount               amount of the output claimed by this tx input
     * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
     * @param privateKey           private key
     * @return the encoded (in DER format followed by sighash byte) ECDSA signature of this tx for this specific tx input
     */
    public fun signInput(inputIndex: Int, previousOutputScript: List<ScriptElt>, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteArray =
        signInput(inputIndex, Script.write(previousOutputScript), sighashType, amount, signatureVersion, privateKey)

    /**
     *
     * @param inputIndex           index of the tx input that is being processed
     * @param previousOutputScript public key script of the output claimed by this tx input
     * @param sighashType          signature hash type, which will be appended to the signature
     * @param privateKey           private key
     * @return the encoded (in DER format followed by sighash byte) ECDSA signature of this tx for this specific tx input
     */
    public fun signInput(inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int, privateKey: PrivateKey): ByteArray =
        signInput(inputIndex, previousOutputScript, sighashType, Satoshi(0L), SigVersion.SIGVERSION_BASE, privateKey)

    public fun signInput(inputIndex: Int, previousOutputScript: ByteVector, sighashType: Int, privateKey: PrivateKey): ByteArray =
        signInput(inputIndex, previousOutputScript.toByteArray(), sighashType, privateKey)

    public fun signInput(inputIndex: Int, previousOutputScript: List<ScriptElt>, sighashType: Int, privateKey: PrivateKey): ByteArray =
        signInput(inputIndex, Script.write(previousOutputScript), sighashType, privateKey)

    /**
     * This methods uses a SpentOutputs instance that will lazily compute previous outputs hashes once, which is more efficient if you have many inputs to sign.
     * @param inputIndex index of the transaction input being signed
     * @param inputs UTXOs spent by this transaction
     * @param sighashType signature hash type
     * @param sigVersion signature version
     * @param tapleaf when spending a tapscript, the hash of the corresponding script leaf must be provided
     * @param annex (optional) taproot annex
     */
    public fun hashForSigningSchnorr(
        inputIndex: Int,
        inputs: SpentOutputs,
        sighashType: Int,
        sigVersion: Int,
        tapleaf: ByteVector32? = null,
        annex: ByteVector? = null,
        codeSeparatorPos: Long? = null,
    ): ByteVector32 {
        val out = ByteArrayOutput()
        out.write(0)
        require(sighashType <= 0x03 || (sighashType in 0x81..0x83))

        out.write(sighashType)
        val txData = transactionData(inputs, sighashType)
        out.write(txData)
        val (extFlag, keyVersion) = when (sigVersion) {
            SigVersion.SIGVERSION_TAPSCRIPT -> Pair(1, 0)
            else -> Pair(0, 0)
        }
        val spendType = 2 * extFlag + (if (annex != null) 1 else 0)
        out.write(spendType)
        val inputType = sighashType and SigHash.SIGHASH_INPUT_MASK
        if (inputType == SigHash.SIGHASH_ANYONECANPAY) {
            OutPoint.write(txIn[inputIndex].outPoint, out)
            TxOut.write(inputs[inputIndex], out)
            writeUInt32(txIn[inputIndex].sequence.toUInt(), out)
        } else {
            writeUInt32(inputIndex.toUInt(), out)
        }
        if (annex != null) {
            val buffer = ByteArrayOutput()
            writeScript(annex, buffer)
            val annexHash = Crypto.sha256(buffer.toByteArray())
            out.write(annexHash)
        }
        val outputType = if (sighashType == SigHash.SIGHASH_DEFAULT) SigHash.SIGHASH_ALL else sighashType and SigHash.SIGHASH_OUTPUT_MASK
        if (outputType == SigHash.SIGHASH_SINGLE) {
            require(inputIndex < txOut.size) { "SIGHASH_SINGLE requires a corresponding output" }
            out.write(Crypto.sha256(TxOut.write(txOut[inputIndex])))
        }
        if (sigVersion == SigVersion.SIGVERSION_TAPSCRIPT) {
            require(tapleaf != null) { "tapleaf hash is missing" }
            out.write(tapleaf)
            out.write(keyVersion)
            writeUInt32((codeSeparatorPos ?: 0xFFFFFFFFL).toUInt(), out)
        }
        val preimage = out.toByteArray()
        return Crypto.taggedHash(preimage, "TapSighash")
    }

    /**
     * @param inputIndex index of the transaction input being signed
     * @param inputs UTXOs spent by this transaction
     * @param sighashType signature hash type
     * @param sigVersion signature version
     * @param tapleaf when spending a tapscript, the hash of the corresponding script leaf must be provided
     * @param annex (optional) taproot annex
     */
    @Deprecated("use the version that uses SpentOutputs instead")
    public fun hashForSigningSchnorr(
        inputIndex: Int,
        inputs: List<TxOut>,
        sighashType: Int,
        sigVersion: Int,
        tapleaf: ByteVector32? = null,
        annex: ByteVector? = null,
        codeSeparatorPos: Long? = null,
    ): ByteVector32 = hashForSigningSchnorr(inputIndex, SpentOutputs(inputs), sighashType, sigVersion, tapleaf, annex, codeSeparatorPos)

    /** Use this function when spending a taproot key path. */
    public fun hashForSigningTaprootKeyPath(inputIndex: Int, inputs: SpentOutputs, sighashType: Int, annex: ByteVector? = null): ByteVector32 {
        return hashForSigningSchnorr(inputIndex, inputs, sighashType, SigVersion.SIGVERSION_TAPROOT, annex = annex)
    }

    @Deprecated("use the version that uses SpentOutputs instead")
    public fun hashForSigningTaprootKeyPath(inputIndex: Int, inputs: List<TxOut>, sighashType: Int, annex: ByteVector? = null): ByteVector32 {
        return hashForSigningSchnorr(inputIndex, SpentOutputs(inputs), sighashType, SigVersion.SIGVERSION_TAPROOT, annex = annex)
    }

    /** Use this function when spending a taproot script path. */
    public fun hashForSigningTaprootScriptPath(inputIndex: Int, inputs: SpentOutputs, sighashType: Int, tapleaf: ByteVector32, annex: ByteVector? = null): ByteVector32 {
        return hashForSigningSchnorr(inputIndex, inputs, sighashType, SigVersion.SIGVERSION_TAPSCRIPT, tapleaf, annex)
    }

    @Deprecated("use the version that uses SpentOutputs instead")
    public fun hashForSigningTaprootScriptPath(inputIndex: Int, inputs: List<TxOut>, sighashType: Int, tapleaf: ByteVector32, annex: ByteVector? = null): ByteVector32 {
        return hashForSigningSchnorr(inputIndex, SpentOutputs(inputs), sighashType, SigVersion.SIGVERSION_TAPSCRIPT, tapleaf, annex)
    }

    /**
     * Sign a taproot tx input, using the internal key path.
     *
     * @param privateKey private key.
     * @param inputIndex index of the tx input that is being signed.
     * @param inputs list of all UTXOs spent by this transaction.
     * @param sighashType signature hash type, which will be appended to the signature (if not default).
     * @param scriptTree tapscript tree of the signed input, if it has script paths.
     * @return the schnorr signature of this tx for this specific tx input.
     */
    public fun signInputTaprootKeyPath(privateKey: PrivateKey, inputIndex: Int, inputs: SpentOutputs, sighashType: Int, scriptTree: ScriptTree?, annex: ByteVector? = null, auxrand32: ByteVector32? = null): ByteVector64 {
        val data = hashForSigningTaprootKeyPath(inputIndex, inputs, sighashType, annex)
        val tweak = scriptTree?.hash()?.let { Crypto.TaprootTweak.ScriptPathTweak(it) } ?: Crypto.TaprootTweak.KeyPathTweak
        return Crypto.signSchnorr(data, privateKey, tweak, auxrand32)
    }

    @Deprecated("use SpentOutputs instead")
    public fun signInputTaprootKeyPath(privateKey: PrivateKey, inputIndex: Int, inputs: List<TxOut>, sighashType: Int, scriptTree: ScriptTree?, annex: ByteVector? = null, auxrand32: ByteVector32? = null): ByteVector64 =
        signInputTaprootKeyPath(privateKey, inputIndex, SpentOutputs(inputs), sighashType, scriptTree, annex, auxrand32)

    /**
     * Sign a taproot tx input, using one of its script paths.
     *
     * @param privateKey private key.
     * @param inputIndex index of the tx input that is being signed.
     * @param inputs list of all UTXOs spent by this transaction.
     * @param sighashType signature hash type, which will be appended to the signature (if not default).
     * @param tapleaf tapscript leaf hash of the script that is being spent.
     * @return the schnorr signature of this tx for this specific tx input and the given script leaf.
     */
    public fun signInputTaprootScriptPath(
        privateKey: PrivateKey,
        inputIndex: Int,
        inputs: SpentOutputs,
        sighashType: Int,
        tapleaf: ByteVector32,
        annex: ByteVector? = null,
        auxrand32: ByteVector32? = null
    ): ByteVector64 {
        val data = hashForSigningTaprootScriptPath(inputIndex, inputs, sighashType, tapleaf, annex)
        return Crypto.signSchnorr(data, privateKey, null, auxrand32)
    }

    @Deprecated("use SpentOutputs instead")
    public fun signInputTaprootScriptPath(
        privateKey: PrivateKey,
        inputIndex: Int,
        inputs: List<TxOut>,
        sighashType: Int,
        tapleaf: ByteVector32,
        annex: ByteVector? = null,
        auxrand32: ByteVector32? = null
    ): ByteVector64 = signInputTaprootScriptPath(privateKey, inputIndex, SpentOutputs(inputs), sighashType, tapleaf, annex, auxrand32)

    /**
     * Check all transaction witnesses for standardness
     * @param spentOutputs outputs spent by this transaction
     * @return true if all witnesses pass standardness checks
     */
    public fun isWitnessStandard(spentOutputs: Map<OutPoint, TxOut>): Boolean {
        if (isCoinbase())
            return true // Coinbases are skipped

        val prevouts = SpentOutputs(txIn.map { spentOutputs[it.outPoint] ?: TxOut(Satoshi(-1L), ByteVector.empty) })
        for (i in txIn.indices) {
            // We don't care if witness for this input is empty, since it must not be bloated.
            // If the script is invalid without witness, it would be caught sooner or later during validation.
            if (txIn[i].witness.isNull())
                continue

            val prev = spentOutputs[txIn[i].outPoint] ?: TxOut(Satoshi(-1L), ByteVector.empty)

            // get the scriptPubKey corresponding to this input:
            var prevScript = prev.publicKeyScript

            // witness stuffing detected
            if (Script.isPay2Anchor(prevScript)) {
                return false
            }

            var p2sh = false
            if (Script.isPay2sh(prevScript.toByteArray())) {
                // If the scriptPubKey is P2SH, we try to extract the redeemScript casually by converting the scriptSig
                // into a stack. We do not check IsPushOnly nor compare the hash as these will be done later anyway.
                // If the check fails at this stage, we know that this txid must be a bad one.
                // We use SCRIPT_VERIFY_NONE so the lazy hashes in prevouts will never be computed
                val ctx = Script.Context(this, i, prev.amount, prevouts)
                val runner = Script.Runner(ctx, ScriptFlags.SCRIPT_VERIFY_NONE)
                val stack = runCatching { runner.run(txIn[i].signatureScript.toByteArray(), SigVersion.SIGVERSION_BASE) }.getOrElse { return false }
                if (stack.isEmpty())
                    return false
                // our stack is top-first: the redeem script (last element pushed) is at the head
                prevScript = stack.first()
                p2sh = true
            }

            // Non-witness program must not be associated with any witness
            val (witnessVersion, witnessProgram) = Script.isWitnessProgram(prevScript.toByteArray()) ?: return false

            // Check P2WSH standard limits
            if (witnessVersion == 0 && witnessProgram.size == Script.WITNESS_V0_SCRIPTHASH_SIZE) {
                if (txIn[i].witness.stack.last().size() > Script.MAX_STANDARD_P2WSH_SCRIPT_SIZE)
                    return false
                val sizeWitnessStack = txIn[i].witness.stack.size - 1
                if (sizeWitnessStack > Script.MAX_STANDARD_P2WSH_STACK_ITEMS)
                    return false
                for (j in 0 until sizeWitnessStack) {
                    if (txIn[i].witness.stack[j].size() > Script.MAX_STANDARD_P2WSH_STACK_ITEM_SIZE)
                        return false
                }
            }

            // Check policy limits for Taproot spends:
            // - MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE limit for stack item size
            // - No annexes
            if (witnessVersion == 1 && witnessProgram.size == Script.WITNESS_V1_TAPROOT_SIZE && !p2sh) {
                // Taproot spend (non-P2SH-wrapped, version 1, witness program size 32; see BIP 341)
                var stack = txIn[i].witness.stack
                if (stack.size >= 2 && !stack.last().isEmpty() && stack.last()[0].toInt() == Script.ANNEX_TAG) {
                    // Annexes are nonstandard as long as no semantics are defined for them.
                    return false
                }
                if (stack.size >= 2) {
                    // Script path spend (2 or more stack elements after removing optional annex)
                    val control_block = stack.last()
                    stack = stack.dropLast(2)
                    if (control_block.isEmpty()) return false // Empty control block is invalid
                    if ((control_block[0].toInt() and Script.TAPROOT_LEAF_MASK) == Script.TAPROOT_LEAF_TAPSCRIPT) {
                        // Leaf version 0xc0 (aka Tapscript, see BIP 342)
                        if (stack.any { it.size() > Script.MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE })
                            return false
                    }
                } else if (stack.size == 1) {
                    // Key path spend (1 stack element after removing optional annex)
                    // (no policy rules apply)
                } else {
                    // 0 stack elements; this is already invalid by consensus rules
                    return false
                }
            }
        }
        return true
    }

    public fun correctlySpends(previousOutputs: Map<OutPoint, TxOut>, scriptFlags: Int) {
        val prevouts = SpentOutputs(txIn.map { previousOutputs[it.outPoint]!! })
        for (i in 0 until txIn.count()) {
            if (OutPoint.isCoinbase(txIn.elementAt(i).outPoint)) continue
            val prevOutput = previousOutputs.getValue(txIn[i].outPoint)
            val prevOutputScript = prevOutput.publicKeyScript
            val amount = prevOutput.amount
            val ctx = Script.Context(this, i, amount, prevouts)
            val runner = Script.Runner(ctx, scriptFlags)
            if (!runner.verifyScripts(txIn[i].signatureScript, prevOutputScript, txIn[i].witness)) throw RuntimeException("tx ${txid} does not spend its input #$i")
        }
    }

    public fun correctlySpends(inputs: List<Transaction>, scriptFlags: Int) {
        val map = mutableMapOf<OutPoint, TxOut>()
        for (outPoint in txIn.map { it.outPoint }) {
            val prevTx = inputs.find { it.txid == outPoint.txid }
            val prevOut = prevTx?.txOut!![outPoint.index.toInt()]
            map[outPoint] = prevOut
        }
        correctlySpends(map.toMap(), scriptFlags)
    }

    public fun correctlySpends(input: Transaction, scriptFlags: Int) {
        correctlySpends(listOf(input), scriptFlags)
    }

    override fun toString(): String {
        return Hex.encode(write(this))
    }

    @Suppress("PARAMETER_NAME_CHANGED_ON_OVERRIDE", "DEPRECATION")
    public companion object : BtcSerializer<Transaction>() {
        public const val SERIALIZE_TRANSACTION_NO_WITNESS: Long = 0x40000000L

        // if lockTime >= LOCKTIME_THRESHOLD it is a unix timestamp otherwise it is a block height
        public const val LOCKTIME_THRESHOLD: Long = 500000000L

        /**
         * @param version protocol version (and NOT transaction version !)
         * @return true if protocol version specifies that witness data is to be serialized
         */
        @JvmStatic
        public fun serializeTxWitness(version: Long): Boolean = (version and SERIALIZE_TRANSACTION_NO_WITNESS) == 0L

        @JvmStatic
        override fun write(tx: Transaction, out: Output, protocolVersion: Long) {
            if (serializeTxWitness(protocolVersion) && tx.hasWitness) {
                writeUInt32(tx.version.toUInt(), out)
                writeUInt8(0x00u, out)
                writeUInt8(0x01u, out)
                writeCollection(tx.txIn, out, TxIn, protocolVersion)
                writeCollection(tx.txOut, out, TxOut, protocolVersion)
                tx.txIn.forEach { ScriptWitness.write(it.witness, out, protocolVersion) }
                writeUInt32(tx.lockTime.toUInt(), out)
            } else {
                writeUInt32(tx.version.toUInt(), out)
                writeCollection(tx.txIn, out, TxIn, protocolVersion)
                writeCollection(tx.txOut, out, TxOut, protocolVersion)
                writeUInt32(tx.lockTime.toUInt(), out)
            }
        }

        @JvmStatic
        override fun write(message: Transaction): ByteArray = super.write(message)

        @JvmStatic
        override fun read(input: Input, protocolVersion: Long): Transaction {
            val version = uint32(input).toLong()
            var inputs = readCollection(input, TxIn, protocolVersion)
            var outputs = listOf<TxOut>()
            var flags = 0
            if (inputs.isEmpty() && serializeTxWitness(protocolVersion)) {
                /* We read a dummy or an empty vin. */
                flags = uint8(input).toInt()
                if (flags != 0) {
                    inputs = readCollection(input, TxIn, protocolVersion)
                    outputs = readCollection(input, TxOut, protocolVersion)
                }
            } else {
                /* We read a non-empty vin. Assume a normal vout follows. */
                outputs = readCollection(input, TxOut, protocolVersion)
            }
            if ((flags and 1) != 0 && serializeTxWitness(protocolVersion)) {
                /* The witness flag is present, and we support witnesses. */
                flags = flags xor 1
                inputs = inputs.map { it.copy(witness = ScriptWitness.read(input, protocolVersion)) }
                require(inputs.any { it.hasWitness }) { "Superfluous witness record" }
            }
            require(flags == 0) { "Unknown transaction optional data" }
            val lockTime = uint32(input).toLong()
            return Transaction(version, inputs, outputs, lockTime)
        }

        @JvmStatic
        override fun read(input: String): Transaction {
            return super.read(input)
        }

        @JvmStatic
        override fun read(input: ByteArray): Transaction {
            return super.read(input)
        }

        @JvmStatic
        override fun validate(input: Transaction) {
            require(input.txIn.isNotEmpty()) { "input list cannot be empty" }
            require(input.txOut.isNotEmpty()) { "output list cannot be empty" }
            // require(Transaction.write(input).size <= Bitcoin.MaxBlockSize)
            // require(input.txOut.map { it.amount }.sum().toLong() <= Bitcoin.MaxMoney) { "sum of outputs amount is invalid" }
            input.txIn.forEach { TxIn.validate(it) }
            input.txOut.forEach { TxOut.validate(it) }
            val outPoints = input.txIn.map { it.outPoint }
            require(outPoints.count() == outPoints.toSet().size) { "duplicate inputs" }
            if (input.isCoinbase()) {
                require(input.txIn.first().signatureScript.size() >= 2) { "coinbase script size" }
                require(input.txIn.first().signatureScript.size() <= 100) { "coinbase script size" }
            } else {
                require(input.txIn.all { !OutPoint.isCoinbase(it.outPoint) }) { "prevout is null" }
            }
        }

        /** Total size of the transaction without witness data. */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun baseSize(tx: Transaction, protocolVersion: Long = PROTOCOL_VERSION): Int = tx.baseSize(protocolVersion)

        /** Total size of the transaction with witness data, if any. */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun totalSize(tx: Transaction, protocolVersion: Long = PROTOCOL_VERSION): Int = tx.totalSize(protocolVersion)

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun weight(tx: Transaction, protocolVersion: Long = PROTOCOL_VERSION): Int = tx.weight(protocolVersion)

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun weight(tx: Transaction): Int = tx.weight()

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun isCoinbase(input: Transaction): Boolean = input.isCoinbase()

        internal fun amountsSha256(inputs: List<TxOut>): ByteArray {
            val buffer = ByteArrayOutput()
            inputs.forEach { writeUInt64(it.amount.toULong(), buffer) }
            return Crypto.sha256(buffer.toByteArray())
        }


        internal fun scriptPubkeysSha256(inputs: List<TxOut>): ByteArray {
            val buffer = ByteArrayOutput()
            inputs.forEach { writeScript(it.publicKeyScript, buffer) }
            return Crypto.sha256(buffer.toByteArray())
        }

        /**
         * prepare a transaction for signing a specific input
         *
         * @param tx                   input transaction
         * @param inputIndex           index of the tx input that is being processed
         * @param previousOutputScript public key script of the output claimed by this tx input
         * @param sighashType          signature hash type
         * @return a new transaction with proper inputs and outputs according to SIGHASH_TYPE rules
         */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun prepareForSigning(tx: Transaction, inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int): Transaction = tx.prepareForSigning(inputIndex, previousOutputScript, sighashType)

        /**
         * hash a tx for signing (pre-segwit)
         *
         * @param tx                   input transaction
         * @param inputIndex           index of the tx input that is being processed
         * @param previousOutputScript public key script of the output claimed by this tx input
         * @param sighashType          signature hash type
         * @return a hash which can be used to sign the referenced tx input
         */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun hashForSigning(tx: Transaction, inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int): ByteArray = tx.hashForSigning(inputIndex, previousOutputScript, sighashType)

        /**
         * hash a tx for signing
         *
         * @param tx                   input transaction
         * @param inputIndex           index of the tx input that is being processed
         * @param previousOutputScript public key script of the output claimed by this tx input
         * @param sighashType          signature hash type
         * @param amount               amount of the output claimed by this input
         * @return a hash which can be used to sign the referenced tx input
         */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun hashForSigning(tx: Transaction, inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int, amount: Satoshi, signatureVersion: Int): ByteArray =
            tx.hashForSigning(inputIndex, previousOutputScript, sighashType, amount, signatureVersion)

        /**
         * hash a tx for signing
         *
         * @param tx                   input transaction
         * @param inputIndex           index of the tx input that is being processed
         * @param previousOutputScript public key script of the output claimed by this tx input
         * @param sighashType          signature hash type
         * @param amount               amount of the output claimed by this input
         * @return a hash which can be used to sign the referenced tx input
         */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun hashForSigning(tx: Transaction, inputIndex: Int, previousOutputScript: List<ScriptElt>, sighashType: Int, amount: Satoshi, signatureVersion: Int): ByteArray =
            hashForSigning(tx, inputIndex, Script.write(previousOutputScript), sighashType, amount, signatureVersion)

        /**
         * sign a tx input
         *
         * @param tx                   input transaction
         * @param inputIndex           index of the tx input that is being processed
         * @param previousOutputScript public key script of the output claimed by this tx input
         * @param sighashType          signature hash type, which will be appended to the signature
         * @param amount               amount of the output claimed by this tx input
         * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
         * @param privateKey           private key
         * @return the encoded (in DER format followed by sighash byte) ECDSA signature of this tx for this specific tx input
         */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun signInput(tx: Transaction, inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteArray =
            tx.signInput(inputIndex, previousOutputScript, sighashType, amount, signatureVersion, privateKey)

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun signInput(tx: Transaction, inputIndex: Int, previousOutputScript: ByteVector, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteArray =
            signInput(tx, inputIndex, previousOutputScript.toByteArray(), sighashType, amount, signatureVersion, privateKey)

        /**
         * sign a tx input
         *
         * @param tx                   input transaction
         * @param inputIndex           index of the tx input that is being processed
         * @param previousOutputScript public key script of the output claimed by this tx input
         * @param sighashType          signature hash type, which will be appended to the signature
         * @param amount               amount of the output claimed by this tx input
         * @param signatureVersion     signature version (1: segwit, 0: pre-segwit)
         * @param privateKey           private key
         * @return the encoded (in DER format followed by sighash byte) ECDSA signature of this tx for this specific tx input
         */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun signInput(tx: Transaction, inputIndex: Int, previousOutputScript: List<ScriptElt>, sighashType: Int, amount: Satoshi, signatureVersion: Int, privateKey: PrivateKey): ByteArray =
            signInput(tx, inputIndex, Script.write(previousOutputScript), sighashType, amount, signatureVersion, privateKey)

        /**
         *
         * @param tx                   input transaction
         * @param inputIndex           index of the tx input that is being processed
         * @param previousOutputScript public key script of the output claimed by this tx input
         * @param sighashType          signature hash type, which will be appended to the signature
         * @param privateKey           private key
         * @return the encoded (in DER format followed by sighash byte) ECDSA signature of this tx for this specific tx input
         */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun signInput(tx: Transaction, inputIndex: Int, previousOutputScript: ByteArray, sighashType: Int, privateKey: PrivateKey): ByteArray =
            signInput(tx, inputIndex, previousOutputScript, sighashType, Satoshi(0L), SigVersion.SIGVERSION_BASE, privateKey)

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun signInput(tx: Transaction, inputIndex: Int, previousOutputScript: ByteVector, sighashType: Int, privateKey: PrivateKey): ByteArray =
            signInput(tx, inputIndex, previousOutputScript.toByteArray(), sighashType, privateKey)

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun signInput(tx: Transaction, inputIndex: Int, previousOutputScript: List<ScriptElt>, sighashType: Int, privateKey: PrivateKey): ByteArray =
            signInput(tx, inputIndex, Script.write(previousOutputScript), sighashType, privateKey)

        /**
         * @param sig ECDSA signature in compact format
         * @param sighashType signature hash type, which will be appended to the signature
         * @return an ECDSA signature in the format used in transaction witnesses and scripts: DER encoded followed by a sighash byte
         */
        @JvmStatic
        public fun encodeWitnessEcdsaSig(sig: ByteVector64, sighashType: Int): ByteArray {
            return Secp256k1.compact2der(sig.toByteArray()) + sighashType.toByte()
        }

        /**
         * @param tx transaction to sign
         * @param inputIndex index of the transaction input being signed
         * @param inputs UTXOs spent by this transaction
         * @param sighashType signature hash type
         * @param sigVersion signature version
         * @param tapleaf when spending a tapscript, the hash of the corresponding script leaf must be provided
         * @param annex (optional) taproot annex
         */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun hashForSigningSchnorr(
            tx: Transaction,
            inputIndex: Int,
            inputs: List<TxOut>,
            sighashType: Int,
            sigVersion: Int,
            tapleaf: ByteVector32? = null,
            annex: ByteVector? = null,
            codeSeparatorPos: Long? = null,
        ): ByteVector32 = tx.hashForSigningSchnorr(inputIndex, SpentOutputs(inputs), sighashType, sigVersion, tapleaf, annex, codeSeparatorPos)

        /** Use this function when spending a taproot key path. */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun hashForSigningTaprootKeyPath(tx: Transaction, inputIndex: Int, inputs: List<TxOut>, sighashType: Int, annex: ByteVector? = null): ByteVector32 {
            return hashForSigningSchnorr(tx, inputIndex, inputs, sighashType, SigVersion.SIGVERSION_TAPROOT, annex = annex)
        }

        /** Use this function when spending a taproot script path. */
        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun hashForSigningTaprootScriptPath(tx: Transaction, inputIndex: Int, inputs: List<TxOut>, sighashType: Int, tapleaf: ByteVector32, annex: ByteVector? = null): ByteVector32 {
            return hashForSigningSchnorr(tx, inputIndex, inputs, sighashType, SigVersion.SIGVERSION_TAPSCRIPT, tapleaf, annex)
        }

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun signInputTaprootKeyPath(privateKey: PrivateKey, tx: Transaction, inputIndex: Int, inputs: List<TxOut>, sighashType: Int, scriptTree: ScriptTree?, annex: ByteVector? = null, auxrand32: ByteVector32? = null): ByteVector64 =
            tx.signInputTaprootKeyPath(privateKey, inputIndex, inputs, sighashType, scriptTree, annex, auxrand32)

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun signInputTaprootScriptPath(
            privateKey: PrivateKey,
            tx: Transaction,
            inputIndex: Int,
            inputs: List<TxOut>,
            sighashType: Int,
            tapleaf: ByteVector32,
            annex: ByteVector? = null,
            auxrand32: ByteVector32? = null
        ): ByteVector64 = tx.signInputTaprootScriptPath(privateKey, inputIndex, inputs, sighashType, tapleaf, annex, auxrand32)

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun correctlySpends(tx: Transaction, previousOutputs: Map<OutPoint, TxOut>, scriptFlags: Int): Unit = tx.correctlySpends(previousOutputs, scriptFlags)

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun correctlySpends(tx: Transaction, inputs: List<Transaction>, scriptFlags: Int): Unit = tx.correctlySpends(inputs, scriptFlags)

        @Deprecated(level = DeprecationLevel.WARNING, message = "using instance methods instead")
        @JvmStatic
        public fun correctlySpends(tx: Transaction, parent: Transaction, scriptFlags: Int): Unit = correctlySpends(tx, listOf(parent), scriptFlags)
    }

    override fun serializer(): BtcSerializer<Transaction> = Transaction
}
