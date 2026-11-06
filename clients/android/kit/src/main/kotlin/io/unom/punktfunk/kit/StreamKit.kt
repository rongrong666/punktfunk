package io.unom.punktfunk.kit

import java.util.concurrent.CopyOnWriteArrayList

enum class StreamState {
    CONNECTING,
    READY,
    ENDED,
    ERROR,
}

data class StreamEvent(
    val state: StreamState,
    val reason: String? = null,
)

fun interface StreamEventListener {
    fun onEvent(event: StreamEvent)
}

object StreamKit {
    private val listeners = CopyOnWriteArrayList<StreamEventListener>()

    fun addListener(listener: StreamEventListener): () -> Unit {
        listeners += listener
        return { listeners -= listener }
    }

    fun emit(state: StreamState, reason: String? = null) {
        val event = StreamEvent(state, reason)
        listeners.forEach { it.onEvent(event) }
    }
}
