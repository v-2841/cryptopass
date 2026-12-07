// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

import android.app.Activity
import android.app.ActivityManager
import android.content.pm.ApplicationInfo
import android.content.res.Configuration
import android.os.Bundle
import android.view.View
import android.view.WindowInsets
import android.view.WindowInsetsController
import android.view.WindowManager
import android.widget.EditText
import android.widget.FrameLayout
import android.window.OnBackInvokedCallback
import android.window.OnBackInvokedDispatcher
import kotlin.concurrent.thread

const val REPO_URL = "github.com/v-2841/cryptopass"

/**
 * The only activity. Screens live in a stack; everything typed lives in
 * them and is erased when the app leaves the screen (onStop).
 */
class MainActivity : Activity() {
    lateinit var palette: Palette
        private set
    private lateinit var root: FrameLayout
    private val stack = ArrayList<Screen>()
    private var task = 0
    private var problem = 0
    private var backRegistered = false
    private val backCallback = OnBackInvokedCallback { stack.lastOrNull()?.back() }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(null) // nothing is ever restored
        protectWindow()
        palette = Palette(this)
        problem = SelfTest.problem()
        root = FrameLayout(this).apply {
            // Touches that pass through another app's window are dropped.
            filterTouchesWhenObscured = true
            // Accessibility services that are not accessibility tools (such
            // as screen readers) see nothing of the app.
            setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
            setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(
                    WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime(),
                )
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                WindowInsets.CONSUMED
            }
        }
        setContentView(root)
        reset()
    }

    private fun protectWindow() {
        // No screenshots, screen recording or picture in Recents. Debug builds
        // allow screenshots, so that the screens can be checked.
        if (applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE == 0) {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        setRecentsScreenshotEnabled(false)
        // Other apps' overlays are hidden while the app is on screen.
        window.setHideOverlayWindows(true)
        window.isNavigationBarContrastEnforced = false
    }

    override fun onSaveInstanceState(outState: Bundle) {
        // Nothing is saved: after a restart the app starts from scratch.
    }

    override fun onStop() {
        super.onStop()
        cancelWork()
        reset()
    }

    override fun onDestroy() {
        cancelWork()
        for (screen in stack) screen.wipe()
        stack.clear()
        super.onDestroy()
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        palette = Palette(this)
        render()
    }

    /** Erases every screen and shows the home screen. */
    fun reset() {
        for (screen in stack) screen.wipe()
        stack.clear()
        stack += if (problem != 0) FatalScreen(this, problem) else HomeScreen(this)
        render()
    }

    /** Erases every screen and shows [screen] above the home screen. */
    fun home(screen: Screen) {
        for (old in stack) old.wipe()
        stack.clear()
        stack += HomeScreen(this)
        stack += screen
        render()
    }

    fun push(screen: Screen) {
        stack += screen
        render()
    }

    /** Closes the top screen; [wipe] is false when another screen keeps it. */
    fun pop(wipe: Boolean = true) {
        val top = stack.removeAt(stack.lastIndex)
        if (wipe) top.wipe()
        if (stack.isEmpty()) reset() else render()
    }

    fun replace(screen: Screen) {
        stack.removeAt(stack.lastIndex).wipe()
        push(screen)
    }

    fun render() {
        val screen = stack.last()
        root.setBackgroundColor(palette.background)
        root.removeAllViews()
        root.addView(screen.build(), FrameLayout.LayoutParams(-1, -1))

        val wantsBack = stack.size > 1
        if (wantsBack != backRegistered) {
            if (wantsBack) {
                onBackInvokedDispatcher.registerOnBackInvokedCallback(
                    OnBackInvokedDispatcher.PRIORITY_DEFAULT, backCallback,
                )
            } else {
                onBackInvokedDispatcher.unregisterOnBackInvokedCallback(backCallback)
            }
            backRegistered = wantsBack
        }

        val light = resources.getBoolean(R.bool.light)
        val bars = WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
            WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
        window.insetsController?.setSystemBarsAppearance(if (light) bars else 0, bars)
        root.requestApplyInsets()
        if (screen.keepScreenOn) {
            window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        } else {
            window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        }
        showKeyboard(screen.focus())
    }

    /** Opens the system keyboard for [field], or closes it. */
    private fun showKeyboard(field: EditText?) {
        val controller = window.insetsController ?: return
        if (field != null) {
            field.requestFocus()
            controller.show(WindowInsets.Type.ime())
        } else {
            currentFocus?.clearFocus()
            controller.hide(WindowInsets.Type.ime())
        }
    }

    /**
     * Runs a slow scrypt computation off the main thread behind a busy
     * screen. Back on that screen, or leaving the app, cancels it: then the
     * result, if one still arrives, goes to [discard] instead of [done].
     */
    fun <T> compute(message: String, work: (epoch: Int) -> T, discard: (T) -> Unit, done: (Result<T>) -> Unit) {
        val id = ++task
        val epoch = Scrypt.epoch()
        val busy = BusyScreen(this, message)
        push(busy)
        thread(name = "scrypt") {
            val result = runCatching { work(epoch) }
            runOnUiThread {
                if (id == task && stack.lastOrNull() === busy) {
                    stack.removeAt(stack.lastIndex)
                    done(result)
                } else {
                    result.onSuccess(discard)
                }
            }
        }
    }

    /**
     * False if the phone clearly lacks the memory scrypt needs at 2^[logN]:
     * on 64-bit Android a too large allocation does not fail, the system
     * kills the app instead.
     */
    fun hasMemoryFor(logN: Int): Boolean {
        val info = ActivityManager.MemoryInfo()
        getSystemService(ActivityManager::class.java).getMemoryInfo(info)
        val needed = (128L * Format.SCRYPT_R) shl logN
        return info.availMem - info.threshold > needed
    }

    fun cancelWork() {
        task++
        // Without the native library (see SelfTest) nothing can be running.
        if (problem != R.string.fatal_native) Scrypt.cancel()
    }

    val version: String
        get() = packageManager.getPackageInfo(packageName, 0).versionName ?: ""
}

/** Checks run at start: the app refuses to work if any of them fails. */
object SelfTest {
    // Made by cryptopass.py with N = 2^10 and the password "pw".
    private const val CODE =
        "0490M40H289H858P2WC1J6GV3GEHW7XD9CCED8NQ4PQ012XWRGD6A8ST0A92317P89JFK21XF6A67GM44DC3VA4M"
    private const val PHRASE = "gravity machine north sort system female filter attitude volume fold " +
        "club stay feature office ecology stable narrow fog"

    /** A string resource that explains the problem, or 0. */
    fun problem(): Int {
        if (!Words.isIntact()) return R.string.fatal_words
        try {
            Scrypt.epoch()
        } catch (e: Throwable) {
            return R.string.fatal_native
        }
        return try {
            val words = Cipher.decrypt(CODE, "pw".toByteArray(), Scrypt.epoch())
            val expected = PHRASE.split(' ').map(Words::indexOf).toIntArray()
            if (words.contentEquals(expected)) 0 else R.string.fatal_self_test
        } catch (e: Exception) {
            R.string.fatal_self_test
        }
    }
}
