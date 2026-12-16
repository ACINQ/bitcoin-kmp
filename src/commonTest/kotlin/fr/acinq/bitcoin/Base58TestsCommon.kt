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

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class Base58TestsCommon {
    @Test
    fun `basic encode-decode tests`() {
        assertEquals("JxF12TrwUP45BMd", Base58.encode("Hello World".encodeToByteArray()))
        assertEquals("1", Base58.encode(ByteArray(1)))
        assertEquals("1111111", Base58.encode(ByteArray(7)))
        assertEquals("", Base58.encode(ByteArray(0)))
    }

    @Test
    fun `reject invalid characters`() {
        // characters that are not in the base58 alphabet, including characters outside of the latin-1 range
        listOf("0", "O", "I", "l", "+", "/", "\u00e9", "\u0100", "\u20ac", "\ud83d\ude00").forEach {
            assertFailsWith<IllegalArgumentException>(it) { Base58.decode("1A$it") }
            assertFailsWith<IllegalArgumentException>(it) { Base58Check.decode("1A$it") }
        }
    }
}