package io.unom.punktfunk

import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.unom.punktfunk.kit.Gamepad
import io.unom.punktfunk.kit.GamepadRouter
import io.unom.punktfunk.kit.NativeBridge
import kotlin.math.hypot
import kotlin.math.roundToInt

@Composable
fun VirtualControls(
    handle: Long,
    router: () -> GamepadRouter?,
    onKeyboard: () -> Unit,
) {
    var gamepadVisible by remember { mutableStateOf(false) }
    var pad by remember { mutableStateOf<GamepadRouter.ExternalPad?>(null) }

    LaunchedEffect(gamepadVisible) {
        if (gamepadVisible && pad == null) {
            pad = router()?.openExternal(Gamepad.PREF_XBOX360)
        } else if (!gamepadVisible) {
            pad?.close()
            pad = null
        }
    }
    DisposableEffect(Unit) {
        onDispose {
            pad?.close()
            pad = null
        }
    }

    BoxWithConstraints(Modifier.fillMaxSize()) {
        val density = LocalDensity.current
        val ballSizePx = with(density) { 52.dp.toPx() }
        var ballPosition by remember(maxWidth, maxHeight) {
            mutableStateOf(
                Offset(
                    (constraints.maxWidth - ballSizePx) / 2f,
                    (constraints.maxHeight - ballSizePx - with(density) { 20.dp.toPx() })
                        .coerceAtLeast(0f),
                )
            )
        }

        fun clampBall(position: Offset): Offset = Offset(
            position.x.coerceIn(0f, (constraints.maxWidth - ballSizePx).coerceAtLeast(0f)),
            position.y.coerceIn(0f, (constraints.maxHeight - ballSizePx).coerceAtLeast(0f)),
        )

        if (gamepadVisible) {
            pad?.let { VirtualGamepad(it) }
        }

        if (!gamepadVisible) {
            Row(Modifier.align(Alignment.BottomEnd).padding(end = 18.dp, bottom = 18.dp)) {
                HoldButton("左键", onDown = {
                    NativeBridge.nativeSendPointerButton(handle, 1, true)
                }, onUp = {
                    NativeBridge.nativeSendPointerButton(handle, 1, false)
                })
                Spacer(Modifier.size(10.dp))
                HoldButton("右键", onDown = {
                    NativeBridge.nativeSendPointerButton(handle, 3, true)
                }, onUp = {
                    NativeBridge.nativeSendPointerButton(handle, 3, false)
                })
            }
        }

        Box(
            modifier = Modifier
                .offset { IntOffset(ballPosition.x.roundToInt(), ballPosition.y.roundToInt()) }
                .size(52.dp)
                .background(Color(0f, 0f, 0f, 0.72f), CircleShape)
                .pointerInput(Unit) {
                    detectTapGestures(
                        onTap = { gamepadVisible = !gamepadVisible },
                        onLongPress = { onKeyboard() },
                    )
                }
                .pointerInput(Unit) {
                    detectDragGestures { change, amount ->
                        change.consume()
                        ballPosition = clampBall(ballPosition + amount)
                    }
                },
            contentAlignment = Alignment.Center,
        ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Text(if (gamepadVisible) "关闭" else "手柄", color = Color.White, fontSize = 13.sp)
                Text("长按键盘", color = Color.White.copy(alpha = 0.75f), fontSize = 9.sp)
            }
        }
    }
}

@Composable
private fun VirtualGamepad(pad: GamepadRouter.ExternalPad) {
    Box(Modifier.fillMaxSize()) {
        Row(Modifier.align(Alignment.TopCenter).padding(top = 16.dp)) {
            HoldButton("选择", onDown = { pad.button(Gamepad.BTN_BACK, true) }, onUp = { pad.button(Gamepad.BTN_BACK, false) })
            Spacer(Modifier.size(12.dp))
            HoldButton("开始", onDown = { pad.button(Gamepad.BTN_START, true) }, onUp = { pad.button(Gamepad.BTN_START, false) })
        }
        Row(Modifier.fillMaxSize().padding(start = 24.dp, end = 24.dp, top = 88.dp, bottom = 20.dp)) {
            Column(
                modifier = Modifier.fillMaxHeight().width(170.dp),
                verticalArrangement = Arrangement.SpaceBetween,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Row {
                    HoldButton("LB", onDown = { pad.button(Gamepad.BTN_LB, true) }, onUp = { pad.button(Gamepad.BTN_LB, false) })
                    Spacer(Modifier.size(12.dp))
                    HoldButton("LT", onDown = { pad.axis(Gamepad.AXIS_LT, 255) }, onUp = { pad.axis(Gamepad.AXIS_LT, 0) })
                }
                DPad(pad, Modifier)
                Joystick(
                    Modifier,
                    onMove = { x, y -> pad.axis(Gamepad.AXIS_LS_X, x); pad.axis(Gamepad.AXIS_LS_Y, y) },
                )
            }
            Spacer(Modifier.weight(1f))
            Column(
                modifier = Modifier.fillMaxHeight().width(170.dp),
                verticalArrangement = Arrangement.SpaceBetween,
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Row {
                    HoldButton("RT", onDown = { pad.axis(Gamepad.AXIS_RT, 255) }, onUp = { pad.axis(Gamepad.AXIS_RT, 0) })
                    Spacer(Modifier.size(12.dp))
                    HoldButton("RB", onDown = { pad.button(Gamepad.BTN_RB, true) }, onUp = { pad.button(Gamepad.BTN_RB, false) })
                }
                FaceButtons(pad, Modifier)
                Joystick(
                    Modifier,
                    onMove = { x, y -> pad.axis(Gamepad.AXIS_RS_X, x); pad.axis(Gamepad.AXIS_RS_Y, y) },
                )
            }
        }
    }
}

@Composable
private fun HoldButton(label: String, onDown: () -> Unit, onUp: () -> Unit) {
    Box(
        modifier = Modifier
            .size(56.dp)
            .background(Color(0f, 0f, 0f, 0.52f), CircleShape)
            .pointerInput(label) {
                awaitEachGesture {
                    awaitFirstDown()
                    try {
                        onDown()
                        while (true) {
                            val event = awaitPointerEvent()
                            if (event.changes.none { it.pressed }) break
                        }
                    } finally {
                        onUp()
                    }
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        Text(label, color = Color.White, fontSize = 12.sp)
    }
}

@Composable
private fun Joystick(modifier: Modifier, onMove: (Int, Int) -> Unit) {
    var knob by remember { mutableStateOf(Offset.Zero) }
    fun move(position: Offset, width: Int, height: Int) {
        val radius = width.coerceAtMost(height) / 2f
        val raw = position - Offset(width / 2f, height / 2f)
        val scale = if (hypot(raw.x, raw.y) > radius && radius > 0f) radius / hypot(raw.x, raw.y) else 1f
        val clamped = raw * scale
        knob = clamped
        onMove(
            (clamped.x / radius * 32767f).roundToInt(),
            (-clamped.y / radius * 32767f).roundToInt(),
        )
    }
    Box(
        modifier = modifier
            .size(116.dp)
            .background(Color(0f, 0f, 0f, 0.32f), CircleShape)
            .pointerInput(Unit) {
                awaitEachGesture {
                    val down = awaitFirstDown()
                    try {
                        move(down.position, size.width, size.height)
                        while (true) {
                            val event = awaitPointerEvent()
                            val change = event.changes.firstOrNull { it.id == down.id } ?: continue
                            if (!change.pressed) break
                            move(change.position, size.width, size.height)
                        }
                    } finally {
                        knob = Offset.Zero
                        onMove(0, 0)
                    }
                }
            },
    ) {
        val density = LocalDensity.current
        val knobOffset = with(density) { 18.dp.toPx() }
        Box(
            Modifier
                .align(Alignment.Center)
                .offset {
                    IntOffset(
                        (knob.x * knobOffset / 58f).roundToInt(),
                        (knob.y * knobOffset / 58f).roundToInt(),
                    )
                }
                .size(40.dp)
                .background(Color(1f, 1f, 1f, 0.62f), CircleShape),
        )
    }
}

@Composable
private fun DPad(pad: GamepadRouter.ExternalPad, modifier: Modifier) {
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        SmallGameButton("↑", Gamepad.BTN_DPAD_UP, pad)
        Row {
            SmallGameButton("←", Gamepad.BTN_DPAD_LEFT, pad)
            Spacer(Modifier.size(42.dp))
            SmallGameButton("→", Gamepad.BTN_DPAD_RIGHT, pad)
        }
        SmallGameButton("↓", Gamepad.BTN_DPAD_DOWN, pad)
    }
}

@Composable
private fun FaceButtons(pad: GamepadRouter.ExternalPad, modifier: Modifier) {
    Column(modifier, horizontalAlignment = Alignment.CenterHorizontally) {
        SmallGameButton("Y", Gamepad.BTN_Y, pad)
        Row {
            SmallGameButton("X", Gamepad.BTN_X, pad)
            Spacer(Modifier.size(42.dp))
            SmallGameButton("B", Gamepad.BTN_B, pad)
        }
        SmallGameButton("A", Gamepad.BTN_A, pad)
    }
}

@Composable
private fun SmallGameButton(label: String, bit: Int, pad: GamepadRouter.ExternalPad) {
    HoldButton(label, onDown = { pad.button(bit, true) }, onUp = { pad.button(bit, false) })
}
