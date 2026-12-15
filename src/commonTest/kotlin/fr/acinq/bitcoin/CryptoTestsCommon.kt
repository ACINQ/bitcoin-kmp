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

import fr.acinq.secp256k1.Hex
import fr.acinq.secp256k1.Secp256k1
import fr.acinq.secp256k1.Secp256k1Exception
import kotlinx.io.buffered
import kotlinx.io.files.Path
import kotlinx.io.files.SystemFileSystem
import kotlinx.io.readLine
import kotlin.random.Random
import kotlin.test.*

class CryptoTestsCommon {

    @Test
    fun `import private keys`() {
        // exported from the bitcoin client running in testnet mode
        val address = "mhW1BQDyhbTsnHEuB1n7yuj9V81TbeRfTY"
        val privateKey = "cRp4uUnreGMZN8vB7nQFX6XWMHU5Lc73HMAhmcDEwHfbgRS66Cqp"

        val (version, _) = Base58Check.decode(privateKey)
        assertEquals(Base58.Prefix.SecretKeyTestnet, version)
        val (priv, compressed) = PrivateKey.fromBase58(privateKey, Base58.Prefix.SecretKeyTestnet)
        assertTrue(compressed)
        assertEquals(priv.value, ByteVector32("7e39cf5faec688ce096d40726ec9322fb1f29ea7254f547dad788f9160753587"))
        assertContentEquals(priv.compress(), Hex.decode("7e39cf5faec688ce096d40726ec9322fb1f29ea7254f547dad788f916075358701"))
        val publicKey = priv.publicKey()
        val computedAddress = Base58Check.encode(Base58.Prefix.PubkeyAddressTestnet, publicKey.hash160())
        assertEquals(address, computedAddress)
    }

    @Test
    fun `toString does not leak private key`() {
        val priv = PrivateKey.fromHex("BCF69F7AFF3273B864F9DD76896FACE8E3D3CF69A133585C8177816F14FC9B55")
        assertEquals("<private_key>", priv.toString())
    }

    @Test
    fun `validate private keys`() {
        val validPrivKey = PrivateKey.fromHex("BCF69F7AFF3273B864F9DD76896FACE8E3D3CF69A133585C8177816F14FC9B55")
        assertTrue(validPrivKey.isValid())
        // Valid private keys must not be 0.
        val zeroPrivKey = PrivateKey.fromHex("0000000000000000000000000000000000000000000000000000000000000000")
        assertFalse(zeroPrivKey.isValid())
        // Valid private keys must be strictly below the curve order.
        val belowCurveOrder = PrivateKey.fromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140")
        assertTrue(belowCurveOrder.isValid())
        val curveOrder = PrivateKey.fromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
        assertFalse(curveOrder.isValid())
        val aboveCurveOrder = PrivateKey.fromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF")
        assertFalse(aboveCurveOrder.isValid())
    }

    @Test
    fun `check generator`() {
        val check = Secp256k1.pubkeyCreate(Hex.decode("0000000000000000000000000000000000000000000000000000000000000001"))
        assertEquals(PublicKey.Generator, PublicKey.parse(check))
    }

    @Test
    fun `generate public keys from private keys`() {
        val privateKey1 = PrivateKey.fromHex("18E14A7B6A307F426A94F8114701E7C8E774E7F9A47E2C2035DB29A206321725")
        val publicKey1 = privateKey1.publicKey()
        assertEquals(publicKey1.value, ByteVector("0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352"))

        val privateKey2 = PrivateKey.fromHex("BCF69F7AFF3273B864F9DD76896FACE8E3D3CF69A133585C8177816F14FC9B55")
        val publicKey2 = privateKey2.publicKey()
        assertEquals(publicKey2.value, ByteVector("03D7E9DD0C618C65DC2E3972E2AA406CCD34E5E77895C96DC48AF0CB16A1D9B8CE"))

        val address = Base58Check.encode(Base58.Prefix.PubkeyAddress, Crypto.hash160(publicKey2.toUncompressedBin()))
        assertEquals(address, "19FgFQGZy47NcGTJ4hfNdGMwS8EATqoa1X")
    }

    @Test
    fun `compress and decompress public keys`() {
        val publicKey1 = PrivateKey.fromHex("18E14A7B6A307F426A94F8114701E7C8E774E7F9A47E2C2035DB29A206321725").publicKey()
        assertTrue(Crypto.isPubKeyCompressedOrUncompressed(publicKey1.value.toByteArray()))
        assertTrue(Crypto.isPubKeyCompressed(publicKey1.value.toByteArray()))
        assertFalse(Crypto.isPubKeyUncompressed(publicKey1.value.toByteArray()))

        val uncompressed1 = publicKey1.toUncompressedBin()
        assertTrue(Crypto.isPubKeyCompressedOrUncompressed(uncompressed1))
        assertFalse(Crypto.isPubKeyCompressed(uncompressed1))
        assertTrue(Crypto.isPubKeyUncompressed(uncompressed1))

        val compressed1 = PublicKey.compress(uncompressed1)
        assertContentEquals(compressed1, publicKey1.value.toByteArray())
        assertTrue(Crypto.isPubKeyCompressedOrUncompressed(compressed1))
        assertTrue(Crypto.isPubKeyCompressed(compressed1))
        assertFalse(Crypto.isPubKeyUncompressed(compressed1))

        val publicKey2 = PublicKey(compressed1)
        assertTrue(Crypto.isPubKeyCompressedOrUncompressed(publicKey2.value.toByteArray()))
        assertTrue(Crypto.isPubKeyCompressed(publicKey2.value.toByteArray()))
        assertFalse(Crypto.isPubKeyUncompressed(publicKey2.value.toByteArray()))
        assertEquals(publicKey1.value, publicKey2.value)

        assertFails { PublicKey(uncompressed1) }
        val publicKey3 = PublicKey.parse(uncompressed1)
        assertTrue(Crypto.isPubKeyCompressedOrUncompressed(publicKey3.value.toByteArray()))
        assertTrue(Crypto.isPubKeyCompressed(publicKey3.value.toByteArray()))
        assertFalse(Crypto.isPubKeyUncompressed(publicKey3.value.toByteArray()))
        assertEquals(publicKey1.value, publicKey3.value)
    }

    @Test
    fun `create invalid public key`() {
        val privateKey = PrivateKey.fromHex("BCF69F7AFF3273B864F9DD76896FACE8E3D3CF69A133585C8177816F14FC9B55")
        val publicKey = privateKey.publicKey()
        assertTrue(publicKey.isValid())
        val nPublicKey = PublicKey.parse(Secp256k1.pubKeyNegate(publicKey.value.toByteArray()))
        assertTrue(nPublicKey.isValid())
        // The result would be the point at infinity, which isn't a valid curve point.
        assertFails { publicKey - publicKey }
        assertFails { publicKey + nPublicKey }
        // You can't get the public key for an invalid private key.
        val invalidPrivateKey = PrivateKey.fromHex("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
        assertFails { invalidPrivateKey.publicKey() }
        // It is possible to create an invalid public key, but you can detect it.
        val invalidPublicKey = PublicKey.fromHex("020000000000000000000000000000000000000000000000000000000000000007")
        assertFalse(invalidPublicKey.isValid())
    }

    @Test
    fun `sign and verify signatures`() {
        val privateKey = PrivateKey.fromBase58(
            "cRp4uUnreGMZN8vB7nQFX6XWMHU5Lc73HMAhmcDEwHfbgRS66Cqp",
            Base58.Prefix.SecretKeyTestnet
        ).first
        val publicKey = privateKey.publicKey()
        val data = Crypto.sha256("this is a test".encodeToByteArray())
        val encoded = Crypto.sign(data, privateKey)
        assertEquals(ByteVector64("fb36b33afe9308f9eebfcdb0f50cb9c51c72e98a578ee26cabf4a26b5aba1fbf2429e5f5081488190fb01c5165189f2c70e619a3b667e6f1e0fc861d5a8a25d1"), encoded)
        assertTrue(Crypto.verifySignature(data, encoded, publicKey))
    }

    @Test
    fun `reject invalid signature`() {
        val priv = PrivateKey(Random.nextBytes(ByteArray(32)))
        val data = Crypto.sha256("this is a test".encodeToByteArray())
        val sig = Hex.decode("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff").byteVector64()
        assertFalse(Crypto.verifySignature(data, sig, priv.publicKey()))
        assertFalse(Crypto.verifySignatureSchnorr(data.byteVector32(), sig, priv.publicKey().xOnly()))
    }

    @Test
    fun `strict DER validation rejects high-bit length bytes without crashing`() {
        val sig = ByteArray(73)
        sig[0] = 0x30
        sig[1] = 0x46
        sig[2] = 0x02
        sig[3] = 0x80.toByte()

        assertFalse(Crypto.isDERSignature(sig))
    }

    @Test
    fun `lax DER decoder handles BER long-form sequence lengths`() {
        val sig = ByteArray(71)
        sig[0] = 0x30
        sig[1] = 0x81.toByte()
        sig[2] = 0x44
        sig[3] = 0x02
        sig[4] = 0x20
        sig[37] = 0x02
        sig[38] = 0x20

        assertEquals(ByteVector64.Zeroes, Crypto.decodeSignatureLax(sig))
    }

    @Test
    fun `lax DER decoder rejects malformed long-form integer lengths without throwing`() {
        val sig = ByteArray(70)
        sig[0] = 0x30
        sig[1] = 0x44
        sig[2] = 0x02
        sig[3] = 0x81.toByte()
        sig[4] = 0x20

        assertEquals(ByteVector64.Zeroes, Crypto.decodeSignatureLax(sig))
    }


    /** Strict (BIP 66) DER encoding of (r, s), without sighash byte. */
    private fun der(r: ByteArray, s: ByteArray): ByteArray {
        fun int(x: ByteArray): ByteArray {
            val v = x.dropWhile { it == 0.toByte() }.toByteArray().let { if (it.isEmpty()) byteArrayOf(0) else it }
            val padded = if (v[0] < 0) byteArrayOf(0) + v else v
            return byteArrayOf(0x02, padded.size.toByte()) + padded
        }
        val body = int(r) + int(s)
        return byteArrayOf(0x30, body.size.toByte()) + body
    }

    private val priv = PrivateKey.fromHex("0101010101010101010101010101010101010101010101010101010101010101")
    private val pub = priv.publicKey()

    // secp256k1 curve order.
    private val n = Hex.decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
    private val nMinusOne = Hex.decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140")
    private val max = ByteArray(32) { 0xff.toByte() }
    private val one = byteArrayOf(0x01)

    private val overflowing = mapOf(
        "r = 2^256-1" to der(max, one),
        "r = n" to der(n, one),
        "s = 2^256-1" to der(one, max),
        "s = n" to der(one, n),
        "r = s = 2^256-1" to der(max, max),
    )

    @Test
    fun `overflowing signatures are strictly DER-encoded and low-S`() {
        // This is what makes the issue reachable: the encoding checks accept these signatures.
        overflowing.forEach { (name, sig) ->
            assertTrue(Crypto.isDERSignature(sig + SigHash.SIGHASH_ALL.toByte()), name)
            assertTrue(Crypto.checkSignatureEncoding(sig + SigHash.SIGHASH_ALL.toByte(), ScriptFlags.STANDARD_SCRIPT_VERIFY_FLAGS), name)
        }
    }

    @Test
    fun `decodeSignatureLax returns an invalid signature for overflowing scalars`() {
        overflowing.forEach { (name, sig) -> assertEquals(ByteVector64.Zeroes, Crypto.decodeSignatureLax(sig), name) }
        // Boundary: n - 1 is a valid scalar and must be kept as is.
        assertEquals(ByteVector64(nMinusOne + ByteArray(31) + one), Crypto.decodeSignatureLax(der(nMinusOne, one)))
        assertEquals(ByteVector64(ByteArray(31) + one + nMinusOne), Crypto.decodeSignatureLax(der(one, nMinusOne)))
    }

    private data class Spend(val name: String, val scriptPubKey: ByteVector, val scriptSig: ByteVector, val witness: ScriptWitness)

    /** Scripts that succeed iff the signature check *fails* (without NULLFAIL). */
    private fun spends(sig: ByteArray): List<Spend> {
        val sigWithHashType = sig + SigHash.SIGHASH_ALL.toByte()
        val checkSigNot = listOf(OP_PUSHDATA(pub), OP_CHECKSIG, OP_NOT)
        val checkMultiSigNot = listOf(OP_1, OP_PUSHDATA(pub), OP_1, OP_CHECKMULTISIG, OP_NOT)
        return listOf(
            Spend("legacy checksig", Script.write(checkSigNot).byteVector(), Script.write(listOf(OP_PUSHDATA(sigWithHashType))).byteVector(), ScriptWitness.empty),
            Spend("legacy checkmultisig", Script.write(checkMultiSigNot).byteVector(), Script.write(listOf(OP_0, OP_PUSHDATA(sigWithHashType))).byteVector(), ScriptWitness.empty),
            Spend("p2wsh checksig", Script.write(Script.pay2wsh(checkSigNot)).byteVector(), ByteVector.empty, ScriptWitness(listOf(sigWithHashType.byteVector(), Script.write(checkSigNot).byteVector()))),
            Spend("p2wsh checkmultisig", Script.write(Script.pay2wsh(checkMultiSigNot)).byteVector(), ByteVector.empty, ScriptWitness(listOf(ByteVector.empty, sigWithHashType.byteVector(), Script.write(checkMultiSigNot).byteVector()))),
        )
    }

    private fun verify(spend: Spend, flags: Int): Result<Boolean> {
        val prevTx = Transaction(2, listOf(TxIn(OutPoint(TxId(ByteVector32.One), 0), ByteVector.empty, 0)), listOf(TxOut(100_000.sat(), spend.scriptPubKey)), 0)
        val tx = Transaction(2, listOf(TxIn(OutPoint(prevTx, 0), spend.scriptSig, 0, spend.witness)), listOf(TxOut(90_000.sat(), Script.write(Script.pay2wpkh(pub)).byteVector())), 0)
        val runner = Script.Runner(Script.Context(tx, 0, prevTx.txOut[0].amount, SpentOutputs(prevTx.txOut)), flags)
        return runCatching { runner.verifyScripts(spend.scriptSig, spend.scriptPubKey, spend.witness) }
    }

    // Consensus flags, plus the encoding checks that the overflowing signatures satisfy, but without NULLFAIL.
    private val flagsWithoutNullFail = ScriptFlags.MANDATORY_SCRIPT_VERIFY_FLAGS or ScriptFlags.SCRIPT_VERIFY_LOW_S or ScriptFlags.SCRIPT_VERIFY_STRICTENC

    @Test
    fun `overflowing signature makes signature checks fail without error`() {
        overflowing.forEach { (name, sig) ->
            spends(sig).forEach { spend ->
                val result = verify(spend, flagsWithoutNullFail)
                result.exceptionOrNull()?.let { fail("$name / ${spend.name}: unexpected ${it::class.simpleName}: ${it.message}") }
                assertTrue(result.getOrThrow(), "$name / ${spend.name}")
            }
        }
    }

    @Test
    fun `overflowing signature is rejected by NULLFAIL with a script error`() {
        overflowing.forEach { (name, sig) ->
            spends(sig).forEach { spend ->
                val result = verify(spend, flagsWithoutNullFail or ScriptFlags.SCRIPT_VERIFY_NULLFAIL)
                assertFalse(result.exceptionOrNull() is Secp256k1Exception, "$name / ${spend.name}: ${result.exceptionOrNull()}")
                assertFalse(result.getOrDefault(false), "$name / ${spend.name}")
            }
        }
    }

    @Test
    fun `in-range invalid signature behaves the same way`() {
        // Control case: (n - 1, 1) is a valid pair of scalars that doesn't verify. This already works and gives the
        // behaviour expected for overflowing signatures.
        spends(der(nMinusOne, one)).forEach { spend ->
            assertTrue(verify(spend, flagsWithoutNullFail).getOrThrow(), spend.name)
            assertFalse(verify(spend, flagsWithoutNullFail or ScriptFlags.SCRIPT_VERIFY_NULLFAIL).getOrDefault(false), spend.name)
        }
    }

    @Test
    fun `generate deterministic signatures`() {
        val dataset = sequenceOf(
            Triple(
                "0000000000000000000000000000000000000000000000000000000000000001",
                "Satoshi Nakamoto",
                "3045022100934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d802202442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5"
            ),
            Triple(
                "0000000000000000000000000000000000000000000000000000000000000001",
                "Everything should be made as simple as possible, but not simpler.",
                "3044022033a69cd2065432a30f3d1ce4eb0d59b8ab58c74f27c41a7fdb5696ad4e6108c902206f807982866f785d3f6418d24163ddae117b7db4d5fdf0071de069fa54342262"
            ),
            Triple(
                "0000000000000000000000000000000000000000000000000000000000000001",
                "All those moments will be lost in time, like tears in rain. Time to die...",
                "30450221008600dbd41e348fe5c9465ab92d23e3db8b98b873beecd930736488696438cb6b0220547fe64427496db33bf66019dacbf0039c04199abb0122918601db38a72cfc21"
            ),
            Triple(
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140",
                "Satoshi Nakamoto",
                "3045022100fd567d121db66e382991534ada77a6bd3106f0a1098c231e47993447cd6af2d002206b39cd0eb1bc8603e159ef5c20a5c8ad685a45b06ce9bebed3f153d10d93bed5"
            ),
            Triple(
                "f8b8af8ce3c7cca5e300d33939540c10d45ce001b8f252bfbc57ba0342904181",
                "Alan Turing",
                "304402207063ae83e7f62bbb171798131b4a0564b956930092b33b07b395615d9ec7e15c022058dfcc1e00a35e1572f366ffe34ba0fc47db1e7189759b9fb233c5b05ab388ea"
            ),
            Triple(
                "e91671c46231f833a6406ccbea0e3e392c76c167bac1cb013f6f1013980455c2",
                "There is a computer disease that anybody who works with computers knows about. It's a very serious disease and it interferes completely with the work. The trouble with computers is that you 'play' with them!",
                "3045022100b552edd27580141f3b2a5463048cb7cd3e047b97c9f98076c32dbdf85a68718b0220279fa72dd19bfae05577e06c7c0c1900c371fcd5893f7e1d56a37d30174671f6"
            )
        )
        dataset.forEach {
            val (k, m, s) = it
            val compact = Crypto.sign(Crypto.sha256(m.encodeToByteArray()), PrivateKey.fromHex(k))
            val sig = Secp256k1.compact2der(compact.toByteArray())

            assertEquals(Hex.encode(sig), s)
        }
    }

    @Test
    fun `ECDH shared secrets`() {
        val privateKey = PrivateKey.fromHex("BCF69F7AFF3273B864F9DD76896FACE8E3D3CF69A133585C8177816F14FC9B55")
        val publicKey = privateKey.publicKey()
        val shared = Crypto.ecdh(privateKey, publicKey)
        assertEquals("56bc84cffc7db1ca04046fc04ec8f84232c340be789bc4779d221fe8b978af06", Hex.encode(shared))
        val random = Random
        val privateKey1 = PrivateKey(random.nextBytes(32))
        val privateKey2 = PrivateKey(random.nextBytes(32))
        val shared1 = Crypto.ecdh(privateKey1, privateKey2.publicKey())
        val shared2 = Crypto.ecdh(privateKey2, privateKey1.publicKey())
        assertContentEquals(shared1, shared2)
    }

    @Test
    fun `recover public keys from signatures -- random tests`() {
        val random = Random
        val privbytes = ByteArray(32)
        val message = ByteArray(32)
        for (i in 1..100) {
            random.nextBytes(privbytes)
            random.nextBytes(message)

            val priv = PrivateKey(privbytes)
            val pub = priv.publicKey()
            val sig = Crypto.sign(message, priv)
            val (pub1, pub2) = Crypto.recoverPublicKey(sig, message)

            assertTrue(Crypto.verifySignature(message, sig, pub1))
            assertTrue(Crypto.verifySignature(message, sig, pub2))
            assertTrue(pub == pub1 || pub == pub2)
        }
    }

    @Test
    fun `recover public keys from signatures -- secp256k1 test`() {
        var priv: PrivateKey? = null
        var message: ByteVector? = null
        var pub: PublicKey? = null
        var sig: ByteVector? = null
        var recid: Int
        val source = SystemFileSystem.source(Path(TestHelpers.resourcesPath, "recid.txt")).buffered()
        while (true) {
            val line = source.readLine() ?: return
            val values = line.split(" = ")
            val lhs = values[0]
            val rhs = values[1]
            when (lhs) {
                "privkey" -> priv = PrivateKey(ByteVector(rhs).toByteArray())
                "message" -> message = ByteVector(rhs)
                "pubkey" -> pub = PublicKey(ByteVector(rhs))
                "sig" -> sig = run {
                    val reversed = ByteVector(rhs).take(64)
                    ByteVector((reversed.take(32).reversed() + reversed.takeRight(32).reversed()).toByteArray())
                }

                "recid" -> {
                    recid = rhs.toInt()
                    assertEquals(priv!!.publicKey(), pub)
                    val sig1 = Crypto.sign(message!!.toByteArray(), priv)
                    assertEquals(sig1, sig)
                    val pub1 = Crypto.recoverPublicKey(sig1, message.toByteArray(), recid)
                    assertEquals(pub1, pub)
                }
            }
        }
    }

    @Test
    fun `parse public keys`() {
        val compressed = PublicKey.Generator.value.toByteArray()
        val uncompressed = Hex.decode("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
        // y is even, so the hybrid prefix is 06
        val hybrid = uncompressed.copyOf().also { it[0] = 6 }
        assertEquals(PublicKey.Generator, PublicKey.parse(compressed))
        assertEquals(PublicKey.Generator, PublicKey.parse(uncompressed))
        assertEquals(PublicKey.Generator, PublicKey.parse(hybrid))
        val negUncompressed = Secp256k1.pubKeyNegate(uncompressed)
        val negHybrid = negUncompressed.copyOf().also { it[0] = 7 }
        assertEquals(-PublicKey.Generator, PublicKey.parse(negUncompressed))
        assertEquals(-PublicKey.Generator, PublicKey.parse(negHybrid))

        // the returned public key does not share the caller's array
        val input = compressed.copyOf()
        val pub = PublicKey.parse(input)
        input[1] = 0
        assertEquals(PublicKey.Generator, pub)

        val invalid = listOf(
            ByteArray(0),
            ByteArray(10) { 1 },
            ByteArray(33),
            compressed.copyOf().also { it[0] = 4 },
            compressed + byteArrayOf(1),
            compressed.copyOf(32),
            uncompressed.copyOf().also { it[0] = 5 },
            uncompressed.copyOf().also { it[0] = 2 },
            uncompressed + byteArrayOf(0),
            uncompressed.copyOf(64),
        )
        invalid.forEach {
            assertFailsWith<IllegalArgumentException>(Hex.encode(it)) { PublicKey.parse(it) }
            assertFailsWith<IllegalArgumentException>(Hex.encode(it)) { PublicKey.compress(it) }
        }
    }
}
