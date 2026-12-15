package dev.rootdetector.detectors

import org.junit.Assert.assertEquals
import org.junit.Test

class KsuSupercallClassificationTest {
    @Test
    fun answeredFdIsPositive() {
        assertEquals(SupercallOutcome.Answered(7), classifySupercall(7))
        assertEquals(SupercallOutcome.Answered(0), classifySupercall(0))
    }

    @Test
    fun seccompSignalIsBlockedNotNegative() {
        assertEquals(SupercallOutcome.Blocked(31), classifySupercall(-1031))
        assertEquals(SupercallOutcome.Blocked(9), classifySupercall(-1009))
    }

    @Test
    fun errnoIsErrored() {
        assertEquals(SupercallOutcome.Errored(1), classifySupercall(-1))
        assertEquals(SupercallOutcome.Errored(38), classifySupercall(-38))
    }

    @Test
    fun missingLibraryIsUnavailable() {
        assertEquals(SupercallOutcome.Unavailable, classifySupercall(null))
    }
}
