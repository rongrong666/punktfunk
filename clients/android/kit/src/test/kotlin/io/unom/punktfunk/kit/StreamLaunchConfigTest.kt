package io.unom.punktfunk.kit

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class StreamLaunchConfigTest {
    private fun config(server: String) = StreamLaunchConfig(server, "server-pub", "client-key")

    @Test
    fun defaults_match_the_k3_stream_profile() {
        val config = config("192.0.2.10:16001")
        assertNull(config.validationError())
        assertEquals(40_000, config.bitrateKbps)
        assertEquals("hevc", config.codec)
        assertEquals(false, config.hdrEnabled)
        assertEquals("192.0.2.10" to 16001, config.endpoint())
    }

    @Test
    fun endpoint_accepts_bracketed_ipv6() {
        assertEquals("2001:db8::1" to 16001, config("[2001:db8::1]:16001").endpoint())
    }

    @Test(expected = IllegalArgumentException::class)
    fun endpoint_requires_a_valid_port() {
        config("192.0.2.10:0").endpoint()
    }

    @Test
    fun listener_receives_events_until_removed() {
        val events = mutableListOf<StreamState>()
        val remove = StreamKit.addListener { events += it.state }
        StreamKit.emit(StreamState.CONNECTING)
        remove()
        StreamKit.emit(StreamState.ENDED)
        assertEquals(listOf(StreamState.CONNECTING), events)
    }
}
