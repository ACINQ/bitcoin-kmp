/*
 * Copyright 2026 ACINQ SAS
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

import fr.acinq.bitcoin.psbt.Psbt
import fr.acinq.bitcoin.utils.Either
import fr.acinq.secp256k1.Hex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Standard script templates (p2pkh, p2sh, p2wpkh, p2wsh, p2tr) are defined by their exact byte encoding: the hash/key must
 * be pushed with a direct push opcode (0x14 or 0x20). The same data pushed with OP_PUSHDATA1/2/4 is NOT a witness program
 * nor a p2sh script for consensus; it is executed as a plain legacy script, and is in most cases anyone-can-spend.
 * Script classification and address helpers must therefore reject non-minimal pushes.
 */
class NonMinimalPushTestsCommon {
    private val priv = PrivateKey.fromHex("0101010101010101010101010101010101010101010101010101010101010101")
    private val pub = priv.publicKey()
    private val h20 = pub.hash160()
    private val h32 = Crypto.sha256(pub.value)
    private val chains = listOf(Block.LivenetGenesisBlock.hash, Block.Testnet4GenesisBlock.hash, Block.Testnet3GenesisBlock.hash, Block.RegtestGenesisBlock.hash, Block.SignetGenesisBlock.hash)

    // OP_PUSHDATA1 <len>, OP_PUSHDATA2 <len LE16>, OP_PUSHDATA4 <len LE32>
    private fun pushData1(data: ByteArray) = byteArrayOf(0x4c, data.size.toByte()) + data
    private fun pushData2(data: ByteArray) = byteArrayOf(0x4d, data.size.toByte(), 0x00) + data
    private fun pushData4(data: ByteArray) = byteArrayOf(0x4e, data.size.toByte(), 0x00, 0x00, 0x00) + data
    private val nonMinimalPushes = listOf(::pushData1, ::pushData2, ::pushData4)

    private val OP_0 = byteArrayOf(0x00)
    private val OP_1 = byteArrayOf(0x51)

    // Minimal (valid) templates.
    private val p2pkh = Hex.decode("76a914") + h20 + Hex.decode("88ac")
    private val p2sh = Hex.decode("a914") + h20 + Hex.decode("87")
    private val p2wpkh = Hex.decode("0014") + h20
    private val p2wsh = Hex.decode("0020") + h32
    private val p2tr = Hex.decode("5120") + h32

    // Same templates using non-minimal pushes, for each of OP_PUSHDATA1/2/4.
    private val nonMinimalP2pkh = nonMinimalPushes.map { Hex.decode("76a9") + it(h20) + Hex.decode("88ac") }
    private val nonMinimalP2sh = nonMinimalPushes.map { Hex.decode("a9") + it(h20) + Hex.decode("87") }
    private val nonMinimalP2wpkh = nonMinimalPushes.map { OP_0 + it(h20) }
    private val nonMinimalP2wsh = nonMinimalPushes.map { OP_0 + it(h32) }
    private val nonMinimalP2tr = nonMinimalPushes.map { OP_1 + it(h32) }
    // Future segwit versions: OP_2..OP_16 followed by a non-minimal 2-40 bytes push.
    private val nonMinimalFutureWitness = (0x52..0x60).map { byteArrayOf(it.toByte()) + pushData1(ByteArray(20) { 0x33 }) }
    private val allNonMinimal = nonMinimalP2pkh + nonMinimalP2sh + nonMinimalP2wpkh + nonMinimalP2wsh + nonMinimalP2tr + nonMinimalFutureWitness

    @Test
    fun `minimal templates are still recognized`() {
        chains.forEach { chain ->
            assertEquals(Bitcoin.computeP2PkhAddress(pub, chain), Bitcoin.addressFromPublicKeyScript(chain, p2pkh).right)
            assertEquals(Bitcoin.computeP2WpkhAddress(pub, chain), Bitcoin.addressFromPublicKeyScript(chain, p2wpkh).right)
            assertTrue(Bitcoin.addressFromPublicKeyScript(chain, p2sh).isRight)
            assertTrue(Bitcoin.addressFromPublicKeyScript(chain, p2wsh).isRight)
            assertTrue(Bitcoin.addressFromPublicKeyScript(chain, p2tr).isRight)
        }
        assertTrue(Script.isPay2pkh(Script.parse(p2pkh)))
        assertTrue(Script.isPay2sh(Script.parse(p2sh)))
        assertTrue(Script.isPay2wpkh(Script.parse(p2wpkh)))
        assertTrue(Script.isPay2wsh(Script.parse(p2wsh)))
        assertTrue(Script.isPay2tr(Script.parse(p2tr)))
        assertEquals(0, Script.getWitnessVersion(p2wpkh.byteVector()))
        assertEquals(1, Script.getWitnessVersion(p2tr.byteVector()))
        assertEquals(XonlyPublicKey(h32.byteVector32()), Script.pay2trOutputKey(p2tr))
    }

    @Test
    fun `non-minimal templates are not standard scripts`() {
        (nonMinimalP2pkh).forEach { assertFalse(Script.isPay2pkh(Script.parse(it)), Hex.encode(it)) }
        (nonMinimalP2sh).forEach { assertFalse(Script.isPay2sh(Script.parse(it)), Hex.encode(it)) }
        (nonMinimalP2wpkh).forEach { assertFalse(Script.isPay2wpkh(Script.parse(it)), Hex.encode(it)) }
        (nonMinimalP2wsh).forEach { assertFalse(Script.isPay2wsh(Script.parse(it)), Hex.encode(it)) }
        (nonMinimalP2tr).forEach {
            assertFalse(Script.isPay2tr(Script.parse(it)), Hex.encode(it))
            assertNull(Script.pay2trOutputKey(it), Hex.encode(it))
        }
        (nonMinimalP2wpkh + nonMinimalP2wsh + nonMinimalP2tr + nonMinimalFutureWitness).forEach {
            assertFalse(Script.isNativeWitnessScript(it.byteVector()), Hex.encode(it))
            assertFalse(Script.isNativeWitnessScript(Script.parse(it)), Hex.encode(it))
            assertNull(Script.getWitnessVersion(it.byteVector()), Hex.encode(it))
            assertNull(Script.getWitnessVersion(Script.parse(it)), Hex.encode(it))
        }
    }

    @Test
    fun `parsed and raw script matchers agree`() {
        (allNonMinimal + listOf(p2pkh, p2sh, p2wpkh, p2wsh, p2tr)).forEach {
            val parsed = Script.parse(it)
            val hex = Hex.encode(it)
            assertEquals(Script.isPay2pkh(it), Script.isPay2pkh(parsed), hex)
            assertEquals(Script.isPay2sh(it), Script.isPay2sh(parsed), hex)
            assertEquals(Script.isPay2wpkh(it), Script.isPay2wpkh(parsed), hex)
            assertEquals(Script.isPay2wsh(it), Script.isPay2wsh(parsed), hex)
            assertEquals(Script.isPay2tr(it), Script.isPay2tr(parsed), hex)
        }
    }

    @Test
    fun `no address for non-minimal templates`() {
        chains.forEach { chain ->
            allNonMinimal.forEach {
                assertEquals(Either.Left(BitcoinError.InvalidScript), Bitcoin.addressFromPublicKeyScript(chain, it), Hex.encode(it))
                assertEquals(Either.Left(BitcoinError.InvalidScript), Bitcoin.addressFromPublicKeyScript(chain, Script.parse(it)), Hex.encode(it))
            }
        }
    }

    @Test
    fun `getWitnessVersion does not throw on non-witness 2-element scripts`() {
        listOf(
            listOf(OP_RETURN, OP_PUSHDATA(h20)),
            listOf(OP_DUP, OP_PUSHDATA(h32)),
            listOf(OP_PUSHDATA(h20), OP_PUSHDATA(h20)),
        ).forEach {
            assertNull(Script.getWitnessVersion(it))
            assertFalse(Script.isNativeWitnessScript(it))
        }
    }

    @Test
    fun `non-minimal p2wpkh is anyone-can-spend`() {
        // This documents why the classification matters: consensus executes this script as legacy script, and an empty
        // scriptSig with an empty witness is enough to spend it.
        nonMinimalP2wpkh.forEach { script ->
            val prevTx = Transaction(2, listOf(TxIn(OutPoint(TxId(ByteVector32.One), 0), ByteVector.empty, 0)), listOf(TxOut(100_000.sat(), script.byteVector())), 0)
            val tx = Transaction(2, listOf(TxIn(OutPoint(prevTx, 0), ByteVector.empty, 0)), listOf(TxOut(90_000.sat(), p2wpkh.byteVector())), 0)
            tx.correctlySpends(listOf(prevTx), ScriptFlags.MANDATORY_SCRIPT_VERIFY_FLAGS)
        }
    }

    @Test
    fun `psbt does not sign inputs with non-minimal witness utxo`() {
        (nonMinimalP2wpkh + nonMinimalP2tr).forEach { script ->
            val prevTx = Transaction(2, listOf(TxIn(OutPoint(TxId(ByteVector32.One), 0), ByteVector.empty, 0)), listOf(TxOut(100_000.sat(), script.byteVector())), 0)
            val tx = Transaction(2, listOf(TxIn(OutPoint(prevTx, 0), ByteVector.empty, 0)), listOf(TxOut(90_000.sat(), p2wpkh.byteVector())), 0)
            val psbt = Psbt(tx).updateWitnessInputTx(prevTx, 0, taprootInternalKey = pub.xOnly()).right!!
            assertTrue(psbt.sign(priv, 0).isLeft, Hex.encode(script))
        }
    }
}
