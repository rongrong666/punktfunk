package io.unom.punktfunk.kit

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Pure JVM test of [SessionAccess] — the bit values are an ABI contract with
 * `punktfunk_core::quic::access` (wire == store == this mirror), and the preset labels are the
 * §3.2 naming rule the Access chip renders from: three levels people reason about, "Custom" for
 * anything else, derived from the mask so they cannot drift. Run: `./gradlew :kit:testDebugUnitTest`.
 */
class SessionAccessTest {

    /** Bit-for-bit the core vocabulary — a reorder here would mislabel every session. */
    @Test
    fun `bits mirror punktfunk-core`() {
        assertEquals(1, SessionAccess.GAMEPAD)
        assertEquals(2, SessionAccess.POINTER)
        assertEquals(4, SessionAccess.KEYBOARD)
        assertEquals(8, SessionAccess.CLIPBOARD)
        assertEquals(16, SessionAccess.MIC)
        assertEquals(32, SessionAccess.LAUNCH)
        assertEquals(0x3F, SessionAccess.ALL)
    }

    @Test
    fun `preset labels derive from the mask`() {
        assertEquals("完全控制", SessionAccess.label(SessionAccess.ALL))
        assertEquals("仅控制器", SessionAccess.label(SessionAccess.GAMEPAD))
        assertEquals("仅观看", SessionAccess.label(0))
        // Any other combination is Custom — including controller + clipboard, the design's
        // media-remote example.
        assertEquals(
            "自定义",
            SessionAccess.label(SessionAccess.GAMEPAD or SessionAccess.CLIPBOARD),
        )
        assertEquals("自定义", SessionAccess.label(SessionAccess.ALL and SessionAccess.LAUNCH.inv()))
    }

    @Test
    fun `remaining label is compact and never empty`() {
        assertEquals("1 小时 58 分", SessionAccess.remainingLabel(7130))
        assertEquals("2 小时", SessionAccess.remainingLabel(7200))
        assertEquals("12 分钟", SessionAccess.remainingLabel(725))
        assertEquals("45 秒", SessionAccess.remainingLabel(45))
        assertEquals("0 秒", SessionAccess.remainingLabel(0))
    }
}
