package fr.acinq.bitcoin

import fr.acinq.bitcoin.Bitcoin.addressFromPublicKeyScript
import fr.acinq.bitcoin.Bitcoin.addressToPublicKeyScript
import fr.acinq.bitcoin.Bitcoin.computeP2PkhAddress
import fr.acinq.bitcoin.Bitcoin.computeP2ShOfP2WpkhAddress
import fr.acinq.bitcoin.Bitcoin.computeP2WpkhAddress
import fr.acinq.secp256k1.Hex
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue

class BitcoinTestsCommon {
    @Test
    fun `update lists`() {
        assertEquals(listOf(5).updated(0, 1), listOf(1))
        val l = listOf(2, 3, 5, 7, 11, 13, 17)
        assertFails { l.updated(-1, 1) }
        assertEquals(l.updated(0, 1), listOf(1, 3, 5, 7, 11, 13, 17))
        assertEquals(l.updated(1, 1), listOf(2, 1, 5, 7, 11, 13, 17))
        assertEquals(l.updated(2, 1), listOf(2, 3, 1, 7, 11, 13, 17))
        assertEquals(l.updated(3, 1), listOf(2, 3, 5, 1, 11, 13, 17))
        assertEquals(l.updated(4, 1), listOf(2, 3, 5, 7, 1, 13, 17))
        assertEquals(l.updated(5, 1), listOf(2, 3, 5, 7, 11, 1, 17))
        assertEquals(l.updated(6, 1), listOf(2, 3, 5, 7, 11, 13, 1))
    }

    @Test
    fun `compute address from pubkey script`() {
        val pub = PrivateKey.fromHex("0101010101010101010101010101010101010101010101010101010101010101").publicKey()

        fun address(script: List<ScriptElt>, chainHash: BlockHash) = addressFromPublicKeyScript(chainHash, script)

        listOf(Block.LivenetGenesisBlock.hash, Block.Testnet4GenesisBlock.hash, Block.Testnet3GenesisBlock.hash, Block.RegtestGenesisBlock.hash, Block.SignetGenesisBlock.hash).forEach {
            assertEquals(address(Script.pay2pkh(pub), it).right, computeP2PkhAddress(pub, it))
            assertEquals(address(Script.pay2wpkh(pub), it).right, computeP2WpkhAddress(pub, it))
            assertEquals(address(Script.pay2sh(Script.pay2wpkh(pub)), it).right, computeP2ShOfP2WpkhAddress(pub, it))
            // all these chain hashes are invalid
            assertTrue(address(Script.pay2pkh(pub), BlockHash(it.value.reversed())).isLeft)
            assertTrue(address(Script.pay2wpkh(pub), BlockHash(it.value.reversed())).isLeft)
            assertTrue(address(Script.pay2sh(Script.pay2wpkh(pub)), BlockHash(it.value.reversed())).isLeft)
        }

        listOf(
            Triple("a91470cfd1da47df7e0bfef97e4aea54589bb8c0a53c87", Block.Testnet4GenesisBlock.hash, "2N3XidLXMNVBRq1ZReFepeV3DRRqBKgkrmK"),
            Triple("76a914b37842f6d94aa536d3c20d85bd475112c53b409088ac", Block.Testnet4GenesisBlock.hash, "mwsuKK65jpjpYQoQih287zZXd7y6X8Gick"),
            Triple("00148558348fde975686571524cb292fa491066a25af", Block.Testnet4GenesisBlock.hash, "tb1qs4vrfr77jatgv4c4yn9jjtayjyrx5fd0jmtnl8"),
            Triple("0014d0b19277b0f76c9512f26d77573fd31a8fd15fc7", Block.Testnet3GenesisBlock.hash, "tb1q6zceyaas7akf2yhjd4m4w07nr28azh78gw79kk"),
            Triple("00203287047df2aa7aade3f394790a9c9d6f9235943f48a012e8a9f2c3300ca4f2d1", Block.Testnet3GenesisBlock.hash, "tb1qx2rsgl0j4fa2mclnj3us48yad7frt9plfzsp969f7tpnqr9y7tgsyprxej"),
            Triple("76a914b17deefe2feab87fef7221cf806bb8ca61f00fa188ac", Block.Testnet3GenesisBlock.hash, "mwhSm2SHhRhd19KZyaQLgJyAtCLnkbzWbf"),
            Triple("a914d3cf9d04f4ecc36df8207b300e46bc6775fc84c087", Block.Testnet3GenesisBlock.hash, "2NCZBGzKadAnLv1ijAqhrKavMuqvxqu18yY"),
            Triple("00145cb882efd643b7d63ae133e4d5e88e10bd5a20d7", Block.LivenetGenesisBlock.hash, "bc1qtjug9m7kgwmavwhpx0jdt6ywzz745gxhxwyn8u"),
            Triple("00208c2865c87ffd33fc5d698c7df9cf2d0fb39d93103c637a06dea32c848ebc3e1d", Block.LivenetGenesisBlock.hash, "bc1q3s5xtjrll5elchtf337lnnedp7eemycs833h5pk75vkgfr4u8cws3ytg02"),
            Triple("76a914536ffa992491508dca0354e52f32a3a7a679a53a88ac", Block.LivenetGenesisBlock.hash, "18cBEMRxXHqzWWCxZNtU91F5sbUNKhL5PX"),
            Triple("a91481b9ac6a59b53927da7277b5ad5460d781b365d987", Block.LivenetGenesisBlock.hash, "3DWwX7NYjnav66qygrm4mBCpiByjammaWy"),
        ).forEach {
            assertEquals(addressFromPublicKeyScript(it.second, Hex.decode(it.first)).right, it.third)
        }
    }

    @Test
    fun `decode base58 addresses`() {
        val pub = PrivateKey.fromHex("0101010101010101010101010101010101010101010101010101010101010101").publicKey()

        // p2pkh
        // valid chain
        assertEquals(addressToPublicKeyScript(Block.Testnet4GenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddressTestnet, pub.hash160())).right, Script.pay2pkh(pub))
        assertEquals(addressToPublicKeyScript(Block.Testnet3GenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddressTestnet, pub.hash160())).right, Script.pay2pkh(pub))
        assertEquals(addressToPublicKeyScript(Block.RegtestGenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddressTestnet, pub.hash160())).right, (Script.pay2pkh(pub)))
        assertEquals(addressToPublicKeyScript(Block.SignetGenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddressTestnet, pub.hash160())).right, Script.pay2pkh(pub))
        assertEquals(addressToPublicKeyScript(Block.LivenetGenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddress, pub.hash160())).right, Script.pay2pkh(pub))

        // wrong chain
        assertEquals(addressToPublicKeyScript(Block.Testnet4GenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddress, pub.hash160())).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.Testnet3GenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddress, pub.hash160())).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.SignetGenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddress, pub.hash160())).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.RegtestGenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddress, pub.hash160())).left, BitcoinError.ChainHashMismatch)

        // p2sh
        val script = Script.write(Script.pay2wpkh(pub))

        // valid chain
        assertEquals(addressToPublicKeyScript(Block.Testnet4GenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddressTestnet, Crypto.hash160(script))).right, Script.pay2sh(script))
        assertEquals(addressToPublicKeyScript(Block.Testnet3GenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddressTestnet, Crypto.hash160(script))).right, Script.pay2sh(script))
        assertEquals(addressToPublicKeyScript(Block.RegtestGenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddressTestnet, Crypto.hash160(script))).right, Script.pay2sh(script))
        assertEquals(addressToPublicKeyScript(Block.SignetGenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddressTestnet, Crypto.hash160(script))).right, Script.pay2sh(script))
        assertEquals(addressToPublicKeyScript(Block.LivenetGenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddress, Crypto.hash160(script))).right, Script.pay2sh(script))

        // wrong chain
        assertEquals(addressToPublicKeyScript(Block.LivenetGenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddressTestnet, Crypto.hash160(script))).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.Testnet4GenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddress, Crypto.hash160(script))).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.Testnet3GenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddress, Crypto.hash160(script))).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.RegtestGenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddress, Crypto.hash160(script))).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.SignetGenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddress, Crypto.hash160(script))).left, BitcoinError.ChainHashMismatch)

        // invalid hash length: p2sh would yield an unspendable script, p2pkh would throw
        listOf(0, 19, 21, 32).forEach { size ->
            val hash = ByteArray(size) { 0x42 }
            assertEquals(addressToPublicKeyScript(Block.LivenetGenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddress, hash)).left, BitcoinError.InvalidAddress)
            assertEquals(addressToPublicKeyScript(Block.Testnet4GenesisBlock.hash, Base58Check.encode(Base58.Prefix.PubkeyAddressTestnet, hash)).left, BitcoinError.InvalidAddress)
            assertEquals(addressToPublicKeyScript(Block.LivenetGenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddress, hash)).left, BitcoinError.InvalidAddress)
            assertEquals(addressToPublicKeyScript(Block.Testnet4GenesisBlock.hash, Base58Check.encode(Base58.Prefix.ScriptAddressTestnet, hash)).left, BitcoinError.InvalidAddress)
        }
    }

    @Test
    fun `decode bech32 addresses`() {
        val pub = PrivateKey.fromHex("0101010101010101010101010101010101010101010101010101010101010101").publicKey()

        // p2wpkh
        assertEquals(addressToPublicKeyScript(Block.LivenetGenesisBlock.hash, Bech32.encodeWitnessAddress("bc", 0, pub.hash160())).right, Script.pay2wpkh(pub))
        assertEquals(addressToPublicKeyScript(Block.Testnet4GenesisBlock.hash, Bech32.encodeWitnessAddress("tb", 0, pub.hash160())).right, Script.pay2wpkh(pub))
        assertEquals(addressToPublicKeyScript(Block.Testnet3GenesisBlock.hash, Bech32.encodeWitnessAddress("tb", 0, pub.hash160())).right, Script.pay2wpkh(pub))
        assertEquals(addressToPublicKeyScript(Block.SignetGenesisBlock.hash, Bech32.encodeWitnessAddress("tb", 0, pub.hash160())).right, Script.pay2wpkh(pub))
        assertEquals(addressToPublicKeyScript(Block.RegtestGenesisBlock.hash, Bech32.encodeWitnessAddress("bcrt", 0, pub.hash160())).right, Script.pay2wpkh(pub))

        // wrong chain
        assertEquals(addressToPublicKeyScript(Block.Testnet4GenesisBlock.hash, Bech32.encodeWitnessAddress("bc", 0, pub.hash160())).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.Testnet3GenesisBlock.hash, Bech32.encodeWitnessAddress("bc", 0, pub.hash160())).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.SignetGenesisBlock.hash, Bech32.encodeWitnessAddress("bc", 0, pub.hash160())).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.LivenetGenesisBlock.hash, Bech32.encodeWitnessAddress("tb", 0, pub.hash160())).left, BitcoinError.ChainHashMismatch)
        assertEquals(addressToPublicKeyScript(Block.LivenetGenesisBlock.hash, Bech32.encodeWitnessAddress("bcrt", 0, pub.hash160())).left, BitcoinError.ChainHashMismatch)

        val script = Script.write(Script.pay2wpkh(pub))
        assertEquals(addressToPublicKeyScript(Block.LivenetGenesisBlock.hash, Bech32.encodeWitnessAddress("bc", 0, Crypto.sha256(script))).right, Script.pay2wsh(script))
        assertEquals(addressToPublicKeyScript(Block.Testnet4GenesisBlock.hash, Bech32.encodeWitnessAddress("tb", 0, Crypto.sha256(script))).right, Script.pay2wsh(script))
        assertEquals(addressToPublicKeyScript(Block.Testnet3GenesisBlock.hash, Bech32.encodeWitnessAddress("tb", 0, Crypto.sha256(script))).right, Script.pay2wsh(script))
        assertEquals(addressToPublicKeyScript(Block.SignetGenesisBlock.hash, Bech32.encodeWitnessAddress("tb", 0, Crypto.sha256(script))).right, Script.pay2wsh(script))
        assertEquals(addressToPublicKeyScript(Block.RegtestGenesisBlock.hash, Bech32.encodeWitnessAddress("bcrt", 0, Crypto.sha256(script))).right, Script.pay2wsh(script))
    }

    @Test
    fun `decode pay-to-anchor addresses`() {
        // P2A is a witness v1 output with a 2-byte program (OP_1 <4e73>): BIP 350 allows v1+ programs of 2 to 40 bytes.
        val program = Hex.decode("4e73")
        assertEquals("bc1pfeessrawgf", Bech32.encodeWitnessAddress("bc", 1, program))
        val addresses = listOf(
            Block.LivenetGenesisBlock.hash to "bc1pfeessrawgf",
            Block.Testnet4GenesisBlock.hash to Bech32.encodeWitnessAddress("tb", 1, program),
            Block.Testnet3GenesisBlock.hash to Bech32.encodeWitnessAddress("tb", 1, program),
            Block.SignetGenesisBlock.hash to Bech32.encodeWitnessAddress("tb", 1, program),
            Block.RegtestGenesisBlock.hash to Bech32.encodeWitnessAddress("bcrt", 1, program),
        )
        addresses.forEach { (chainHash, address) ->
            // The bech32m decoder accepts it...
            val (_, version, decoded) = Bech32.decodeWitnessAddress(address)
            assertEquals(1, version.toInt())
            assertContentEquals(program, decoded)
            // ...so converting it to a public key script must work too, and round-trip.
            assertEquals(Script.pay2anchor, addressToPublicKeyScript(chainHash, address).right, address)
            assertEquals(address, addressFromPublicKeyScript(chainHash, Script.pay2anchor).right)
        }
    }

    @Test
    fun `check genesis block hashes`() {
        assertEquals(Block.RegtestGenesisBlock.blockId, BlockId("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"))
        assertEquals(Block.SignetGenesisBlock.blockId, BlockId("00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6"))
        assertEquals(Block.Testnet3GenesisBlock.blockId, BlockId("000000000933ea01ad0ee984209779baaec3ced90fa3f408719526f8d77f4943"))
        assertEquals(Block.Testnet4GenesisBlock.blockId, BlockId("00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043"))
        assertEquals(Block.LivenetGenesisBlock.blockId, BlockId("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"))
    }

    @Test
    fun `check Chain objects`() {
        assertEquals(Block.RegtestGenesisBlock.hash, Chain.Regtest.chainHash)
        assertEquals(Block.SignetGenesisBlock.hash, Chain.Signet.chainHash)
        assertEquals(Block.Testnet3GenesisBlock.hash, Chain.Testnet3.chainHash)
        assertEquals(Block.Testnet4GenesisBlock.hash, Chain.Testnet4.chainHash)
        assertEquals(Block.LivenetGenesisBlock.hash, Chain.Mainnet.chainHash)
    }
}