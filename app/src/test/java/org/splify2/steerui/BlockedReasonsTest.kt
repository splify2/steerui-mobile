package org.splify2.steerui

import org.junit.Assert.assertEquals
import org.junit.Test

class BlockedReasonsTest {
    @Test fun noHintForEmptyOrLegacyStats() {
        assertEquals("", blockedReasons(LongArray(9)))
        assertEquals("", blockedReasons(longArrayOf(1, 200, 300, 4)))
    }

    @Test fun labelsFollowTheJniOrderAndSkipZeros() {
        assertEquals("правила 1 · обрыв 2 · очередь 3 · размер 4 · прочее 5",
            blockedReasons(longArrayOf(1, 200, 300, 15, 1, 2, 3, 4, 5)))
        assertEquals("обрыв 2 · размер 4000000000",
            blockedReasons(longArrayOf(1, 0, 0, 4000000002L, 0, 2, 0, 4000000000L, 0)))
    }
}
