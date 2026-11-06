package io.unom.punktfunk.streamkit

import android.content.Context
import android.content.Intent
import io.unom.punktfunk.MainActivity
import io.unom.punktfunk.kit.StreamLaunchConfig

class StreamActivity : MainActivity() {
    override fun streamLaunchConfig(): StreamLaunchConfig? {
        @Suppress("DEPRECATION")
        return intent?.getSerializableExtra(EXTRA_CONFIG) as? StreamLaunchConfig
    }

    companion object {
        private const val EXTRA_CONFIG = "streamkit.config"

        @JvmStatic
        fun createIntent(context: Context, config: StreamLaunchConfig): Intent =
            Intent(context, StreamActivity::class.java).putExtra(EXTRA_CONFIG, config)
    }
}
