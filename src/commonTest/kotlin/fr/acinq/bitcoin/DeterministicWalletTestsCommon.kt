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

import fr.acinq.bitcoin.DeterministicWallet.generate
import fr.acinq.bitcoin.DeterministicWallet.hardened
import fr.acinq.bitcoin.DeterministicWallet.isHardened
import fr.acinq.bitcoin.crypto.Pack
import fr.acinq.secp256k1.Hex
import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertNotEquals

class DeterministicWalletTestsCommon {

    fun deriveAndCheck(
        parent: DeterministicWallet.ExtendedPrivateKey,
        childNumber: Long,
        expectedPrivateKey: String,
        expectedPublicKey: String
    ): Pair<DeterministicWallet.ExtendedPrivateKey, DeterministicWallet.ExtendedPublicKey> {
        // derive private key
        val priv = parent.derivePrivateKey(childNumber)
        // check encoding
        assertEquals(priv.encode(testnet = false), expectedPrivateKey)
        // check decoding
        assertEquals(DeterministicWallet.ExtendedPrivateKey.decode(expectedPrivateKey, parent.path).second, priv)
        // check parent field
        assertEquals(priv.parent, parent.fingerprint())
        val pub = priv.extendedPublicKey
        assertEquals(pub.encode(testnet = false), expectedPublicKey)
        assertEquals(DeterministicWallet.ExtendedPublicKey.decode(expectedPublicKey, parent.path).second, pub)
        assertEquals(pub.parent, parent.fingerprint())

        // derive public key if applicable
        if (!isHardened(childNumber)) {
            assertEquals(pub, parent.extendedPublicKey.derivePublicKey(childNumber))
        } else {
            assertFails { parent.extendedPublicKey.derivePublicKey(childNumber) }
        }
        return Pair(priv, pub)
    }

    @Test
    fun `generate and derive keys -- test vector no1`() {
        val m = generate(Hex.decode("000102030405060708090a0b0c0d0e0f"))
        assertEquals(
            m.encode(testnet = false),
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        )

        val m_pub = m.extendedPublicKey
        assertEquals(
            m_pub.encode(testnet = false),
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
        )
        assertEquals(0x3442193E, m.fingerprint())

        val (m0h, _) = deriveAndCheck(
            m, hardened(0),
            "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7",
            "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw"
        )
        assertEquals(0x5C1BD648, m0h.fingerprint())

        val (m0h_1, m0h_1_pub) = deriveAndCheck(
            m0h, 1,
            "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs",
            "xpub6ASuArnXKPbfEwhqN6e3mwBcDTgzisQN1wXN9BJcM47sSikHjJf3UFHKkNAWbWMiGj7Wf5uMash7SyYq527Hqck2AxYysAA7xmALppuCkwQ"
        )
        assertEquals(0xBEF5A2F9, m0h_1.fingerprint())

        val (m0h_1_2h, _) = deriveAndCheck(
            m0h_1, hardened(2),
            "xprv9z4pot5VBttmtdRTWfWQmoH1taj2axGVzFqSb8C9xaxKymcFzXBDptWmT7FwuEzG3ryjH4ktypQSAewRiNMjANTtpgP4mLTj34bhnZX7UiM",
            "xpub6D4BDPcP2GT577Vvch3R8wDkScZWzQzMMUm3PWbmWvVJrZwQY4VUNgqFJPMM3No2dFDFGTsxxpG5uJh7n7epu4trkrX7x7DogT5Uv6fcLW5"
        )
        assertEquals(0xEE7AB90C, m0h_1_2h.fingerprint())

        assertFails {
            m0h_1_pub.derivePublicKey(hardened(2))
        }

        val (m0h_1_2h_2, _) = deriveAndCheck(
            m0h_1_2h, 2,
            "xprvA2JDeKCSNNZky6uBCviVfJSKyQ1mDYahRjijr5idH2WwLsEd4Hsb2Tyh8RfQMuPh7f7RtyzTtdrbdqqsunu5Mm3wDvUAKRHSC34sJ7in334",
            "xpub6FHa3pjLCk84BayeJxFW2SP4XRrFd1JYnxeLeU8EqN3vDfZmbqBqaGJAyiLjTAwm6ZLRQUMv1ZACTj37sR62cfN7fe5JnJ7dh8zL4fiyLHV"
        )
        assertEquals(0xD880D7D8, m0h_1_2h_2.fingerprint())

        val (m0h_1_2h_2_1000000000, _) = deriveAndCheck(
            m0h_1_2h_2, 1000000000L,
            "xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76",
            "xpub6H1LXWLaKsWFhvm6RVpEL9P4KfRZSW7abD2ttkWP3SSQvnyA8FSVqNTEcYFgJS2UaFcxupHiYkro49S8yGasTvXEYBVPamhGW6cFJodrTHy"
        )

        assertEquals(m0h_1_2h_2_1000000000, m.derivePrivateKey("0'/1/2'/2/1000000000"))
    }

    @Test
    fun `generate and derive keys -- test vector no2`() {
        val m = generate(Hex.decode("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542"))
        assertEquals(
            m.encode(testnet = false),
            "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"
        )

        val m_pub = m.extendedPublicKey
        assertEquals(
            m_pub.encode(testnet = false),
            "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB"
        )

        val (m0, _) = deriveAndCheck(
            m, 0L,
            "xprv9vHkqa6EV4sPZHYqZznhT2NPtPCjKuDKGY38FBWLvgaDx45zo9WQRUT3dKYnjwih2yJD9mkrocEZXo1ex8G81dwSM1fwqWpWkeS3v86pgKt",
            "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH"
        )

        val (m0_2147483647h, _) = deriveAndCheck(
            m0, hardened(2147483647),
            "xprv9wSp6B7kry3Vj9m1zSnLvN3xH8RdsPP1Mh7fAaR7aRLcQMKTR2vidYEeEg2mUCTAwCd6vnxVrcjfy2kRgVsFawNzmjuHc2YmYRmagcEPdU9",
            "xpub6ASAVgeehLbnwdqV6UKMHVzgqAG8Gr6riv3Fxxpj8ksbH9ebxaEyBLZ85ySDhKiLDBrQSARLq1uNRts8RuJiHjaDMBU4Zn9h8LZNnBC5y4a"
        )


        val (m0_2147483647h_1, _) = deriveAndCheck(
            m0_2147483647h, 1,
            "xprv9zFnWC6h2cLgpmSA46vutJzBcfJ8yaJGg8cX1e5StJh45BBciYTRXSd25UEPVuesF9yog62tGAQtHjXajPPdbRCHuWS6T8XA2ECKADdw4Ef",
            "xpub6DF8uhdarytz3FWdA8TvFSvvAh8dP3283MY7p2V4SeE2wyWmG5mg5EwVvmdMVCQcoNJxGoWaU9DCWh89LojfZ537wTfunKau47EL2dhHKon"
        )

        val (m0_2147483647h_1_2147483646h, _) = deriveAndCheck(
            m0_2147483647h_1, hardened(2147483646),
            "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc",
            "xpub6ERApfZwUNrhLCkDtcHTcxd75RbzS1ed54G1LkBUHQVHQKqhMkhgbmJbZRkrgZw4koxb5JaHWkY4ALHY2grBGRjaDMzQLcgJvLJuZZvRcEL"
        )

        deriveAndCheck(
            m0_2147483647h_1_2147483646h, 2,
            "xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j",
            "xpub6FnCn6nSzZAw5Tw7cgR9bi15UV96gLZhjDstkXXxvCLsUXBGXPdSnLFbdpq8p9HmGsApME5hQTZ3emM2rnY5agb9rXpVGyy3bdW6EEgAtqt"
        )
    }

    @Test
    fun `generate and derive keys -- test vector no3`() {
        val m = generate(ByteVector("4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be"))
        assertEquals(
            m.encode(testnet = false),
            "xprv9s21ZrQH143K25QhxbucbDDuQ4naNntJRi4KUfWT7xo4EKsHt2QJDu7KXp1A3u7Bi1j8ph3EGsZ9Xvz9dGuVrtHHs7pXeTzjuxBrCmmhgC6"
        )
        assertEquals(
            m.extendedPublicKey.encode(testnet = false),
            "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13"
        )
        deriveAndCheck(
            m, hardened(0),
            "xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L",
            "xpub68NZiKmJWnxxS6aaHmn81bvJeTESw724CRDs6HbuccFQN9Ku14VQrADWgqbhhTHBaohPX4CjNLf9fq9MYo6oDaPPLPxSb7gwQN3ih19Zm4Y"
        )
    }

    @Test
    fun `generate and derive keys -- test vector no4`() {
        val m = generate(ByteVector("3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678"))
        assertEquals(
            m.encode(testnet = false),
            "xprv9s21ZrQH143K48vGoLGRPxgo2JNkJ3J3fqkirQC2zVdk5Dgd5w14S7fRDyHH4dWNHUgkvsvNDCkvAwcSHNAQwhwgNMgZhLtQC63zxwhQmRv"
        )
        assertEquals(
            m.extendedPublicKey.encode(testnet = false),
            "xpub661MyMwAqRbcGczjuMoRm6dXaLDEhW1u34gKenbeYqAix21mdUKJyuyu5F1rzYGVxyL6tmgBUAEPrEz92mBXjByMRiJdba9wpnN37RLLAXa"
        )

        val (m_0h, _) = deriveAndCheck(
            m, hardened(0),
            "xprv9vB7xEWwNp9kh1wQRfCCQMnZUEG21LpbR9NPCNN1dwhiZkjjeGRnaALmPXCX7SgjFTiCTT6bXes17boXtjq3xLpcDjzEuGLQBM5ohqkao9G",
            "xpub69AUMk3qDBi3uW1sXgjCmVjJ2G6WQoYSnNHyzkmdCHEhSZ4tBok37xfFEqHd2AddP56Tqp4o56AePAgCjYdvpW2PU2jbUPFKsav5ut6Ch1m"
        )
        assertEquals(m_0h.privateKey.value[0], 0) // private key starts with 0x00

        deriveAndCheck(
            m_0h, hardened(1),
            "xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1",
            "xpub6BJA1jSqiukeaesWfxe6sNK9CCGaujFFSJLomWHprUL9DePQ4JDkM5d88n49sMGJxrhpjazuXYWdMf17C9T5XnxkopaeS7jGk1GyyVziaMt"
        )
    }

    @Test
    fun `generate and derive keys -- test vector no5`() {
        val testCases = listOf(
            "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6LBpB85b3D2yc8sfvZU521AAwdZafEz7mnzBBsz4wKY5fTtTQBm", // pubkey version / prvkey mismatch
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGTQQD3dC4H2D5GBj7vWvSQaaBv5cxi9gafk7NF3pnBju6dwKvH", // prvkey version / pubkey mismatch
            "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Txnt3siSujt9RCVYsx4qHZGc62TG4McvMGcAUjeuwZdduYEvFn", // invalid pubkey prefix 04
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFGpWnsj83BHtEy5Zt8CcDr1UiRXuWCmTQLxEK9vbz5gPstX92JQ", // invalid prvkey prefix 04
            "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6N8ZMMXctdiCjxTNq964yKkwrkBJJwpzZS4HS2fxvyYUA4q2Xe4", // invalid pubkey prefix 01
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD9y5gkZ6Eq3Rjuahrv17fEQ3Qen6J", // invalid prvkey prefix 01
            "xprv9s2SPatNQ9Vc6GTbVMFPFo7jsaZySyzk7L8n2uqKXJen3KUmvQNTuLh3fhZMBoG3G4ZW1N2kZuHEPY53qmbZzCHshoQnNf4GvELZfqTUrcv", // zero depth with non-zero parent fingerprint
            "xpub661no6RGEX3uJkY4bNnPcw4URcQTrSibUZ4NqJEw5eBkv7ovTwgiT91XX27VbEXGENhYRCf7hyEbWrR3FewATdCEebj6znwMfQkhRYHRLpJ", // zero depth with non-zero parent fingerprint
            "xprv9s21ZrQH4r4TsiLvyLXqM9P7k1K3EYhA1kkD6xuquB5i39AU8KF42acDyL3qsDbU9NmZn6MsGSUYZEsuoePmjzsB3eFKSUEh3Gu1N3cqVUN", // zero depth with non-zero index
            "xpub661MyMwAuDcm6CRQ5N4qiHKrJ39Xe1R1NyfouMKTTWcguwVcfrZJaNvhpebzGerh7gucBvzEQWRugZDuDXjNDRmXzSZe4c7mnTK97pTvGS8", // zero depth with non-zero index
            "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHGMQzT7ayAmfo4z3gY5KfbrZWZ6St24UVf2Qgo6oujFktLHdHY4", // unknown extended key version
            "DMwo58pR1QLEFihHiXPVykYB6fJmsTeHvyTp7hRThAtCX8CvYzgPcn8XnmdfHPmHJiEDXkTiJTVV9rHEBUem2mwVbbNfvT2MTcAqj3nesx8uBf9", // unknown extended key version
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzF93Y5wvzdUayhgkkFoicQZcP3y52uPPxFnfoLZB21Teqt1VvEHx", // private key 0 not in 1..n-1
            "xprv9s21ZrQH143K24Mfq5zL5MhWK9hUhhGbd45hLXo2Pq2oqzMMo63oStZzFAzHGBP2UuGCqWLTAPLcMtD5SDKr24z3aiUvKr9bJpdrcLg1y3G", // private key n not in 1..n-1
            "xpub661MyMwAqRbcEYS8w7XLSVeEsBXy79zSzH1J8vCdxAZningWLdN3zgtU6Q5JXayek4PRsn35jii4veMimro1xefsM58PgBMrvdYre8QyULY", // invalid pubkey 020000000000000000000000000000000000000000000000000000000000000007
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHL", // invalid checksum
        )
        testCases.forEach { testCase ->
            when {
                testCase.startsWith("xpub") -> assertFails { DeterministicWallet.ExtendedPublicKey.decode(testCase) }
                testCase.startsWith("xprv") -> assertFails { DeterministicWallet.ExtendedPrivateKey.decode(testCase) }
                else -> {
                    assertFails { DeterministicWallet.ExtendedPublicKey.decode(testCase) }
                    assertFails { DeterministicWallet.ExtendedPrivateKey.decode(testCase) }
                }
            }
        }
    }

    @Test
    fun `reject extended keys that are not 78 bytes long`() {
        val m = generate(ByteVector("000102030405060708090a0b0c0d0e0f"))
        val xprv = Base58Check.decodeWithIntPrefix(m.encode(testnet = false)).second
        val xpub = Base58Check.decodeWithIntPrefix(m.extendedPublicKey.encode(testnet = false)).second
        // A truncated private key used to be padded with zeroes, which yields a different but perfectly valid key.
        listOf(xprv.dropLast(1).toByteArray(), xprv + byteArrayOf(0)).forEach { bin ->
            assertFails { DeterministicWallet.ExtendedPrivateKey.decode(Base58Check.encode(DeterministicWallet.xprv, bin)) }
        }
        listOf(xpub.dropLast(1).toByteArray(), xpub + byteArrayOf(0)).forEach { bin ->
            assertFails { DeterministicWallet.ExtendedPublicKey.decode(Base58Check.encode(DeterministicWallet.xpub, bin)) }
        }
    }

    @Test
    fun `recover parent private key chain from master public key and child private key`() {
        val m = generate(ByteVector("000102030405060708090a0b0c0d0e0f"))
        assertEquals(
            m.encode(testnet = false),
            "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi"
        )
        val masterPriv = PrivateKey(m.secretkeybytes)
        val masterPub = m.extendedPublicKey
        assertEquals(
            masterPub.encode(testnet = false),
            "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
        )
        assertEquals(m.fingerprint(), 876747070)

        // now we have: the master public key, and a child private key, and we want to climb the tree back up
        // to the master private key
        val m42 = m.derivePrivateKey(42L)
        val I = Crypto.hmac512(masterPub.chaincode.toByteArray(), masterPub.publickeybytes.toByteArray() + Pack.writeInt32BE(42))
        val IL = I.take(32)
        val recovered = PrivateKey(m42.secretkeybytes) - PrivateKey(IL.toByteArray())
        assertContentEquals(masterPriv.value.toByteArray(), recovered.value.toByteArray())
    }

    @Test
    fun `parse string-formatted derivation paths`() {
        assertEquals(KeyPath("m/44'/0'/0'/0"), KeyPath(listOf(hardened(44), hardened(0), hardened(0), 0)))
        assertEquals(KeyPath("m/44h/0h/0h/0"), KeyPath(listOf(hardened(44), hardened(0), hardened(0), 0)))

        assertEquals(KeyPath("m/44'/0'/0'/0").asString('\''), "m/44'/0'/0'/0")
        assertEquals(KeyPath("m/44'/0'/0'/0").asString('h'), "m/44h/0h/0h/0")
        assertEquals(KeyPath("m/44h/0h/0h/0").asString('\''), "m/44'/0'/0'/0")
        assertEquals(KeyPath("m/44h/0h/0h/0").asString('h'), "m/44h/0h/0h/0")

        assertEquals(KeyPath("/44'/0'/0'/0"), KeyPath(listOf(hardened(44), hardened(0), hardened(0), 0)))
        assertEquals(KeyPath("/44h/0h/0h/0"), KeyPath(listOf(hardened(44), hardened(0), hardened(0), 0)))

        assertEquals(KeyPath("44'/0'/0'/0"), KeyPath(listOf(hardened(44), hardened(0), hardened(0), 0)))
        assertEquals(KeyPath("44h/0h/0h/0"), KeyPath(listOf(hardened(44), hardened(0), hardened(0), 0)))

        assertEquals(KeyPath("m/44/0'/0'/0"), KeyPath(listOf(44, hardened(0), hardened(0), 0)))
        assertEquals(KeyPath("m/44/0h/0h/0"), KeyPath(listOf(44, hardened(0), hardened(0), 0)))

        assertEquals(KeyPath("m"), KeyPath(listOf()))
        assertEquals(KeyPath(""), KeyPath(listOf()))
        listOf("aa/1/2/3", "1/'2/3").forEach { path -> assertFails { KeyPath(path) } }
    }

    @Test
    fun `reject hardened indexes and key path components that are not between 0 and 2^31 - 1`() {
        assertEquals(0x80000000L, hardened(0))
        assertEquals(0xFFFFFFFFL, hardened(0x7FFFFFFFL))
        listOf(-1L, 0x80000000L).forEach { index -> assertFails { hardened(index) } }

        assertEquals(KeyPath(listOf(0x7FFFFFFFL, 0xFFFFFFFFL)), KeyPath("m/2147483647/2147483647'"))
        // Path components are indexes between 0 and 2^31 - 1: 2147483648' used to be parsed as 2^32, which was then
        // truncated to 0 in serialized keys while still being derived as a hardened child.
        listOf("m/2147483648'", "m/2147483648h", "m/2147483648", "m/4294967296", "m/-1", "m/-1'", "m//1", "m/'", "m/0''").forEach { path ->
            assertFails { KeyPath(path) }
        }

        val master = generate(ByteVector("000102030405060708090a0b0c0d0e0f"))
        assertEquals(KeyPath("m/2147483647'"), master.derivePrivateKey(0xFFFFFFFFL).path)
    }

    @Test
    fun `derive keys from legacy key paths with child numbers that are not unsigned 32-bit integers`() {
        // lightning-kmp used random 64-bit values in funding key paths: we must keep deriving the same keys for those paths.
        // Reference values were computed with bitcoin-kmp 0.26.0, which didn't check child numbers.
        val master = generate(ByteVector("000102030405060708090a0b0c0d0e0f"))
        val legacyPath = KeyPath(
            listOf(
                0xFEDCBA9812345678uL.toLong(), // negative, bit 31 not set: non-hardened
                0xFEDCBA98DEADBEEFuL.toLong(), // negative, bit 31 set: non-hardened
                0x0123456712345678L, // above 2^32, bit 31 not set: hardened
                0x01234567DEADBEEFL, // above 2^32, bit 31 set: hardened
            )
        )
        val expected = listOf(
            Triple("deb89631623eecc70049165a024d4cfe328665b8ba18bf174abe019c8ea2ee9e", "2570160d2d9cf57cea0c11597c971bff932d5d541c122c727283b8c402585a3e", "03a1424e6ac7c6137f3221da98f5b60b543b02b9027e5757a470f770e4f8991359"),
            Triple("9dbacae71e6d7d0dfc0554e81837b5b0d6bbb8ef331ba94a5f94906342143999", "74c8536cd9dad1aa442f5f54ad063d2cfe8b7f17b0b7f43d40da2918ede2e2f0", "021c19a0151ceb603dbe8f16ca819e5c351bf19d0fc0a853dda1e77ef0d7910d3c"),
            Triple("0acb10f9ca21cf6d24493cec91a2149201f5accc85576638fc21ba95f2404bbf", "8d7b8c31e8fb8695f671f942cb165bbdfb644a2108cdc1f983e644ba14adfaf8", "03b8690219cbf4cf264aeeed1ea0e8404c3314cbe237d8bd311fb5fc81384c71a8"),
            Triple("31783be59a0e310cc48afdc3ff9957bf2d4c398059ace6aede69be12125a91d5", "de2d2b6904dfc0ad1bf41aaedf440e8053281a7bb9a38e2edbe5c16fc4fbb826", "02459fe9b5b2fb909f16276ea516fb62c4f57c4e4cc755d7f6fd476051d0837c5d"),
        )
        var key = master
        legacyPath.path.zip(expected).forEach { (index, ref) ->
            key = key.derivePrivateKey(index)
            assertEquals(ref.first, key.privateKey.value.toHex())
            assertEquals(ref.second, key.chaincode.toHex())
            assertEquals(ref.third, key.publicKey.toHex())
        }
        assertEquals(key, master.derivePrivateKey(legacyPath))
        assertEquals(legacyPath, key.path)
        // Negative values use the non-hardened formula, so we can also derive them from the extended public key.
        assertEquals(PublicKey.fromHex(expected[1].third), master.extendedPublicKey.derivePublicKey(KeyPath(legacyPath.path.take(2))).publicKey)
        // Values above 2^32 are hardened.
        assertFails { master.extendedPublicKey.derivePublicKey(0x0123456712345678L) }
        // Using only the low 32 bits of each value would derive different keys.
        assertNotEquals(key.privateKey, master.derivePrivateKey(KeyPath(legacyPath.path.map { it and 0xFFFFFFFFL })).privateKey)
    }

    @Test
    fun `derive private keys`() {
        val random = Random
        for (i in 0..50) {
            val master = generate(random.nextBytes(32))
            for (j in 0..50) {
                val index = random.nextLong(0, 0x100000000L)
                val priv = master.derivePrivateKey(index)

                val encodedPriv = priv.encode(DeterministicWallet.tprv)
                val (prefixPriv, decodedPriv) = DeterministicWallet.ExtendedPrivateKey.decode(encodedPriv)
                assertEquals(prefixPriv, DeterministicWallet.tprv)
                assertEquals(decodedPriv.chaincode, priv.chaincode)
                assertContentEquals(decodedPriv.secretkeybytes.toByteArray(), priv.secretkeybytes.toByteArray())

                val pub = priv.extendedPublicKey
                val encodedPub = pub.encode(DeterministicWallet.tpub)
                val (prefixPub, decodedPub) = DeterministicWallet.ExtendedPublicKey.decode(encodedPub)
                assertEquals(prefixPub, DeterministicWallet.tpub)
                assertEquals(decodedPub.chaincode, pub.chaincode)
                assertContentEquals(decodedPub.publicKey.value.toByteArray(), pub.publicKey.value.toByteArray())
            }
        }
    }

    @Test
    fun `toString does not leak xpriv`() {
        val m = generate(ByteVector("000102030405060708090a0b0c0d0e0f"))
        assertEquals("<extended_private_key>", m.toString())
    }

}