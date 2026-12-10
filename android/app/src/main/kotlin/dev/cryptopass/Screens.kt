// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

import android.text.Editable
import android.text.TextWatcher
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.inputmethod.EditorInfo
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ProgressBar
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.TextView
import java.nio.CharBuffer
import java.security.SecureRandom

/** One screen of the app. It keeps its own state, which [wipe] erases. */
abstract class Screen(protected val app: MainActivity) {
    protected val palette get() = app.palette

    /** Builds the views from the state; called again after every change of theme or size. */
    abstract fun build(): View

    /** The system back gesture and the back arrow. */
    open fun back() = app.pop()

    open fun wipe() {}

    /** The field that the system keyboard should type into, if any. */
    open fun focus(): EditText? = null

    /** True on screens read for minutes, such as a code to copy by hand. */
    open val keepScreenOn: Boolean get() = false

    protected fun str(id: Int, vararg args: Any): String = app.getString(id, *args)

    protected fun plural(id: Int, count: Int): String = app.resources.getQuantityString(id, count, count)

    protected fun dp(value: Int) = app.dp(value)

    protected fun text(value: CharSequence, color: Int = palette.text, size: Float = 16f) =
        app.label(value, color, size)

    protected fun note(note: Note?) = text(note?.text ?: "", palette.tone(note), 15f).apply {
        visibility = if (note == null) View.GONE else View.VISIBLE
    }

    protected fun View.spaced(top: Int) = apply {
        layoutParams = matchWrap().margins(top = dp(top))
    }

    /**
     * A screen with a top bar and scrolling [content]. [buttons] scroll with
     * the content, right under it: at the bottom of the screen when there
     * is room, else after scrolling, so they never hide what is above them.
     * A [keyboard] stays at the bottom of the screen.
     */
    protected fun page(
        title: CharSequence,
        content: View,
        buttons: View? = null,
        keyboard: View? = null,
        action: View? = null,
        backArrow: Boolean = true,
    ): View {
        content.setPadding(dp(20), dp(4), dp(20), dp(20))
        val column = LinearLayout(app).apply {
            orientation = LinearLayout.VERTICAL
            addView(content, matchWrap())
            if (buttons != null) {
                // Takes the room left on a short screen, pushing the buttons down.
                addView(View(app), LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
                addView(buttons, matchWrap())
            }
        }
        val scroll = ScrollView(app).apply {
            isFillViewport = true
            addView(column)
        }
        return LinearLayout(app).apply {
            orientation = LinearLayout.VERTICAL
            addView(app.topBar(title, palette, if (backArrow) ::back else null, action))
            addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
            if (keyboard != null) addView(keyboard, matchWrap())
        }
    }

    /** Buttons at the bottom of a screen, one under another. */
    protected fun buttons(vararg views: View): View = app.column(dp(16)).apply {
        setPadding(dp(20), dp(8), dp(20), dp(16))
        for ((i, view) in views.withIndex()) {
            addView(view, matchWrap().margins(top = if (i > 0) dp(8) else 0))
        }
    }
}

class HomeScreen(app: MainActivity) : Screen(app) {
    override fun build(): View {
        val content = app.column(0,
            app.label(str(R.string.app_name), palette.text, 34f, MEDIUM),
            text(str(R.string.home_intro), palette.dim, 17f).spaced(12),
            app.button(str(R.string.home_encrypt), Kind.FILLED, palette) {
                app.push(CountScreen(app))
            }.spaced(40),
            app.button(str(R.string.home_decrypt), Kind.TONAL, palette) {
                app.push(CodeScreen(app, null) { code -> app.push(DecryptPasswordScreen(app, code)) })
            }.spaced(12),
            app.button(str(R.string.home_generate), Kind.TONAL, palette) {
                app.push(GenerateScreen(app))
            }.spaced(12),
            app.button(str(R.string.home_help), Kind.PLAIN, palette) {
                app.push(HelpScreen(app))
            }.spaced(12),
        )
        content.setPadding(dp(24), dp(16), dp(24), dp(16))
        content.gravity = Gravity.CENTER_VERTICAL
        val footer = text(str(R.string.home_footer, app.version, REPO_URL), palette.dim, 13f).apply {
            linkRepo(palette.accent)
            gravity = Gravity.CENTER
            setPadding(dp(16), dp(8), dp(16), dp(16))
        }
        return LinearLayout(app).apply {
            orientation = LinearLayout.VERTICAL
            addView(ScrollView(app).apply {
                isFillViewport = true
                addView(content)
            },
                LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f))
            addView(footer, matchWrap())
        }
    }
}

class HelpScreen(app: MainActivity) : Screen(app) {
    override fun build() = page(
        str(R.string.help_title),
        app.column(0,
            text(str(R.string.help_text, REPO_URL, Phrase.PASSWORD_WORDS)),
            text(str(R.string.home_footer, app.version, REPO_URL), palette.dim, 13f).apply {
                linkRepo(palette.accent)
            }.spaced(24),
        ),
    )
}

/** The app cannot be trusted on this device: it only explains why. */
class FatalScreen(app: MainActivity, private val message: Int) : Screen(app) {
    override fun build() = page(str(R.string.fatal_title), text(str(message), palette.error), backArrow = false)
}

/** A message with one way out: back to the home screen. */
class MessageScreen(app: MainActivity, private val title: Int, private val message: Int) : Screen(app) {
    override fun build() = page(
        str(title), text(str(message), palette.error),
        buttons(app.button(str(R.string.done), Kind.FILLED, palette) { app.reset() }),
    )

    override fun back() = app.reset()
}

class BusyScreen(app: MainActivity, private val message: String) : Screen(app) {
    override fun build() = page(
        str(R.string.working),
        app.column(0,
            ProgressBar(app).apply { isIndeterminate = true }.spaced(32),
            text(message).apply { gravity = Gravity.CENTER }.spaced(24),
            text(str(R.string.please_wait), palette.dim).apply { gravity = Gravity.CENTER }.spaced(8),
        ),
    )

    override fun back() {
        app.cancelWork()
        app.pop()
    }
}

// Encryption ---------------------------------------------------------------

class CountScreen(app: MainActivity) : Screen(app) {
    // Kept while going back here, so a phrase of the same length stays.
    private var words: WordsScreen? = null

    override fun build(): View {
        val content = app.column(0, text(str(R.string.count_question)).spaced(8))
        for (count in Format.WORD_COUNTS) {
            content.addView(app.button(plural(R.plurals.words, count), Kind.TONAL, palette) {
                if (words?.count != count) {
                    words?.wipe()
                    words = WordsScreen(app, count)
                }
                app.push(words!!)
            }.spaced(12))
        }
        return page(str(R.string.encrypt), content)
    }

    override fun wipe() {
        words?.wipe()
        words = null
    }
}

class WordsScreen(app: MainActivity, val count: Int) : Screen(app), WordKeyboard.Actions {
    private val cells = Array(count) { "" }
    private var current = 0

    // The cell was just entered: a letter replaces its finished word.
    private var fresh = false
    private var hidden = false
    private var note: Note? = null
    private lateinit var grid: WordGrid
    private lateinit var keyboard: WordKeyboard
    private lateinit var noteView: TextView
    private lateinit var hideButton: View

    override fun build(): View {
        grid = WordGrid(app, palette, count, ::select)
        keyboard = WordKeyboard(app, palette, this)
        noteView = note(null)
        hideButton = app.button(str(if (hidden) R.string.show else R.string.hide), Kind.PLAIN, palette) {
            hidden = !hidden
            app.render()
        }
        val content = app.column(0,
            text(str(R.string.words_hint), palette.dim, 14f),
            grid.spaced(12),
            noteView.spaced(8),
        )
        val view = page(
            str(R.string.words_title, plural(R.plurals.words, count)), content,
            keyboard = keyboard, action = hideButton,
        )
        refresh()
        return view
    }

    // Going back keeps the words: CountScreen holds this screen.
    override fun back() {
        leaving()
        app.pop(wipe = false)
    }

    /** Back on this screen later, a letter starts the current word anew. */
    private fun leaving() {
        fresh = complete(current)
        note = null
    }

    override fun wipe() {
        cells.fill("")
        current = 0
        note = null
    }

    private fun complete(i: Int) = Words.isWord(cells[i])

    private fun allComplete() = cells.indices.all(::complete)

    private fun typed() = if (fresh && complete(current)) "" else cells[current]

    private fun refresh() {
        val text = typed()
        val matches = if (text.isEmpty()) emptyList() else Words.startingWith(text)
        val ghost = if (matches.size == 1) matches[0].substring(text.length) else ""
        grid.show(cells, current, if (fresh && complete(current)) cells[current] else text, ghost, hidden)
        val ready = allComplete()
        keyboard.update(
            { Words.startingWith(text + it).isNotEmpty() },
            // Suggestions would give away a hidden word.
            if (hidden || matches.size == 1 && matches[0] == text) emptyList() else matches,
            str(if (ready) R.string.key_continue else R.string.key_next),
            ready,
        )
        noteView.text = note?.text ?: ""
        noteView.setTextColor(palette.tone(note))
        noteView.visibility = if (note == null) View.GONE else View.VISIBLE
    }

    override fun letter(char: Char) {
        val text = typed() + char
        if (Words.startingWith(text).isEmpty()) return
        cells[current] = text
        fresh = false
        note = null
        refresh()
    }

    override fun backspace() {
        val text = cells[current]
        fresh = false
        note = null
        if (text.isNotEmpty()) {
            cells[current] = text.dropLast(1)
        } else if (current > 0) {
            current--
        }
        refresh()
    }

    override fun clear() {
        cells[current] = ""
        fresh = false
        note = null
        refresh()
    }

    override fun pick(word: String) = accept(word)

    override fun move(step: Int) = select((current + step).coerceIn(0, count - 1))

    private fun select(index: Int) {
        // A word left half-typed is completed if only one word fits.
        val text = cells[current]
        if (text.isNotEmpty() && !Words.isWord(text)) {
            val matches = Words.startingWith(text)
            if (matches.size == 1) cells[current] = matches[0]
        }
        current = index
        fresh = true
        note = null
        refresh()
    }

    override fun next() {
        if (allComplete()) return proceed()
        val text = typed()
        if (text.isEmpty()) return advance()
        val matches = Words.startingWith(text)
        when {
            Words.isWord(text) -> accept(text)
            matches.size == 1 -> accept(matches[0])
            else -> {
                note = Note(str(R.string.many_matches, text, matches.size), Tone.WARN)
                refresh()
            }
        }
    }

    private fun accept(word: String) {
        cells[current] = word
        fresh = true
        note = null
        advance()
    }

    /** Goes to the next unfinished word, if there is one. */
    private fun advance() {
        val next = (1..count).map { (current + it) % count }.firstOrNull { !complete(it) }
        if (next != null && next != current) {
            current = next
            fresh = true
        } else if (next == current) {
            note = Note(str(R.string.words_missing), Tone.WARN)
        }
        refresh()
    }

    private fun proceed() {
        leaving()
        val indices = cells.map(Words::indexOf).toIntArray()
        val kind = Phrase.kind(indices)
        if (kind != null) {
            app.push(EncryptPasswordScreen(app, indices, Note(str(R.string.kind_valid, kind), Tone.OK)))
        } else {
            app.push(ChecksumScreen(app, indices))
        }
    }
}

class ChecksumScreen(app: MainActivity, private val indices: IntArray) : Screen(app) {
    override fun build() = page(
        str(R.string.checksum_title),
        text(str(R.string.checksum_text)),
        buttons(
            app.button(str(R.string.checksum_edit), Kind.FILLED, palette) { app.pop() },
            app.button(str(R.string.checksum_anyway), Kind.TONAL, palette) {
                val info = Note(str(R.string.kind_unknown_encrypt), Tone.WARN)
                app.replace(EncryptPasswordScreen(app, indices.copyOf(), info))
            },
        ),
    )

    override fun wipe() = indices.wipe()
}

class EncryptPasswordScreen(
    app: MainActivity,
    private val indices: IntArray,
    private val info: Note,
) : Screen(app) {
    private val first = app.passwordField(str(R.string.password), false, palette)
    private val second = app.passwordField(str(R.string.repeat), true, palette)
    private var level = Format.DEFAULT_LEVEL
    private var shown = false
    private var warned = false

    // The first field holds a suggested password, which is to be typed into
    // the second one from the written copy: that checks the copy.
    private var suggested = false

    // Showing or hiding the password sets the fields' text again: no edit.
    private var showing = false
    private var note: Note? = null
    private lateinit var intro: TextView
    private lateinit var same: TextView
    private lateinit var noteView: TextView

    init {
        first.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                if (!showing) suggested = false
            }
        })
        val watcher = object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
            override fun afterTextChanged(s: Editable?) {
                if (showing) return
                warned = false
                note = null
                if (::noteView.isInitialized) update()
            }
        }
        first.addTextChangedListener(watcher)
        second.addTextChangedListener(watcher)
        first.setOnEditorActionListener { _, action, _ ->
            if (action == EditorInfo.IME_ACTION_NEXT) second.requestFocus()
            true
        }
        second.setOnEditorActionListener { _, _, _ ->
            submit()
            true
        }
    }

    override fun build(): View {
        for (field in listOf(first, second)) {
            (field.parent as? ViewGroup)?.removeView(field) // kept across rebuilds
            field.setTextColor(palette.text)
            field.setHintTextColor(palette.dim)
            field.background = rounded(palette.surface, dp(12), dp(1), palette.outline)
        }
        showFields()
        intro = text("")
        same = text("", palette.dim, 14f)
        noteView = note(note)
        val levels = RadioGroup(app).apply {
            val names = intArrayOf(R.string.level_standard, R.string.level_strong, R.string.level_paranoid)
            for ((i, name) in names.withIndex()) {
                addView(RadioButton(app).apply {
                    id = View.generateViewId()
                    text = str(name)
                    textSize = 16f
                    setTextColor(palette.text)
                    isChecked = i == level
                    setOnCheckedChangeListener { _, checked -> if (checked) level = i }
                    minHeight = dp(48)
                })
            }
        }
        val show = CheckBox(app).apply {
            text = str(R.string.show_password)
            textSize = 16f
            setTextColor(palette.text)
            isChecked = shown
            minHeight = dp(48)
            setOnCheckedChangeListener { _, checked ->
                shown = checked
                showFields()
            }
        }
        val content = app.column(0,
            note(info),
            intro.spaced(12),
            app.button(str(R.string.suggest_password), Kind.PLAIN, palette, ::suggest).spaced(8),
            first.spaced(12),
            second.spaced(12),
            same.spaced(6),
            show.spaced(4),
            app.label(str(R.string.protection), palette.text, 16f, MEDIUM).spaced(16),
            levels,
            text(str(R.string.protection_note), palette.dim, 14f),
            noteView.spaced(12),
        )
        update()
        return page(
            str(R.string.password_title_encrypt), content,
            buttons(app.button(str(R.string.encrypt_button), Kind.FILLED, palette, ::submit)),
        )
    }

    override fun focus(): EditText =
        if (first.length() > 0 && (second.hasFocus() || suggested)) second else first

    private fun showFields() {
        showing = true
        for (field in listOf(first, second)) {
            field.transformationMethod = if (shown) null else HiddenPassword
            field.setSelection(field.length())
        }
        showing = false
    }

    private fun suggest() {
        val chars = Phrase.newPassword(SecureRandom())
        first.takePassword().wipe()
        second.takePassword().wipe()
        first.text.append(CharBuffer.wrap(chars)) // copied, not kept
        chars.wipe()
        suggested = true
        shown = true
        app.render()
    }

    private fun update() {
        intro.text = if (suggested) {
            str(R.string.password_suggested, Phrase.PASSWORD_WORDS)
        } else {
            str(R.string.password_intro_encrypt, Phrase.PASSWORD_WORDS)
        }
        if (second.length() == 0) {
            same.visibility = View.GONE
        } else {
            val equal = sameText(first.text, second.text)
            same.text = str(if (equal) R.string.same else R.string.different)
            same.setTextColor(if (equal) palette.ok else palette.error)
            same.visibility = View.VISIBLE
        }
        noteView.text = note?.text ?: ""
        noteView.setTextColor(palette.tone(note))
        noteView.visibility = if (note == null) View.GONE else View.VISIBLE
    }

    private fun submit() {
        when {
            first.length() == 0 -> {
                note = Note(str(R.string.type_password), Tone.WARN)
                first.requestFocus()
            }
            !sameText(first.text, second.text) -> {
                note = Note(str(R.string.passwords_differ), Tone.ERROR)
                second.requestFocus()
            }
            Character.codePointCount(first.text, 0, first.length()) < MIN_PASSWORD_LENGTH && !warned -> {
                warned = true
                note = Note(str(R.string.short_password, MIN_PASSWORD_LENGTH), Tone.WARN)
            }
            else -> return start()
        }
        update()
    }

    private fun start() {
        val logN = Format.LEVELS[level]
        if (!app.hasMemoryFor(logN)) {
            note = Note(str(R.string.no_memory_lower), Tone.ERROR)
            return update()
        }
        val chars = first.takePassword()
        second.takePassword().wipe()
        val password = try {
            PasswordBytes.of(chars)
        } catch (e: BadPassword) {
            note = Note(str(R.string.bad_password), Tone.ERROR)
            return app.render()
        } finally {
            chars.wipe()
        }
        val name = str(intArrayOf(R.string.level_standard_name, R.string.level_strong_name, R.string.level_paranoid_name)[level])
        val words = indices.copyOf()
        app.compute(
            str(R.string.encrypting, name),
            work = { epoch ->
                try {
                    val code = Cipher.encrypt(words, password, logN, epoch)
                    // Decrypt once more: the code must give the phrase back.
                    val same = try {
                        val back = Cipher.decrypt(code, password, epoch)
                        back.contentEquals(words).also { back.wipe() }
                    } catch (e: WrongPassword) {
                        false
                    }
                    code to same
                } finally {
                    password.wipe()
                    words.wipe()
                }
            },
            discard = {},
            done = { result ->
                result.onSuccess { (code, same) ->
                    if (same) {
                        app.home(ResultScreen(app, code))
                    } else {
                        app.home(MessageScreen(app, R.string.error_title, R.string.self_check_failed))
                    }
                }.onFailure { error ->
                    note = when (error) {
                        is Scrypt.NoMemory, is OutOfMemoryError -> Note(str(R.string.no_memory_lower), Tone.ERROR)
                        is Scrypt.Cancelled -> null
                        else -> Note(error.toString(), Tone.ERROR)
                    }
                    app.render()
                }
            },
        )
    }

    override fun wipe() {
        indices.wipe()
        first.takePassword().wipe()
        second.takePassword().wipe()
    }
}

class ResultScreen(app: MainActivity, private val code: String) : Screen(app) {
    override val keepScreenOn get() = true
    private var verified = false
    private var leaving = false
    private var note = Note(str(R.string.self_check_ok), Tone.OK)

    override fun build(): View {
        val view = CodeView(app, palette).apply { update(code, null, null, emptySet(), palette.accent) }
        val content = app.column(0,
            text(plural(R.plurals.write_down, code.length)),
            view.spaced(16),
            text(str(R.string.no_lookalikes), palette.dim, 14f).spaced(16),
            // Not a link: leaving for the browser would erase the code.
            text(str(R.string.write_project, REPO_URL), palette.dim, 14f).spaced(4),
            text(str(R.string.keep_password), palette.dim, 14f).spaced(4),
            text(str(R.string.screen_stays_on), palette.dim, 14f).spaced(4),
            note(note).spaced(16),
        )
        // One under another, full width: side by side, a label could wrap
        // on a narrow screen or with a large font.
        val qr = app.button(str(R.string.qr_code), Kind.TONAL, palette) {
            leaving = false
            app.push(QrScreen(app, code))
        }
        return page(
            str(R.string.result_title), content,
            buttons(
                app.button(str(R.string.check_copy), Kind.TONAL, palette, ::check),
                qr,
                app.button(str(R.string.done), Kind.FILLED, palette, ::done),
            ),
        )
    }

    private fun check() {
        leaving = false
        app.push(CodeScreen(app, code) {
            verified = true
            note = Note(str(R.string.copy_ok), Tone.OK)
            app.pop()
        })
    }

    private fun done() {
        if (verified || leaving) return app.reset()
        leaving = true
        note = Note(str(R.string.leave_unverified), Tone.WARN)
        app.render()
    }

    override fun back() = done()
}

class QrScreen(app: MainActivity, private val code: String) : Screen(app) {
    override val keepScreenOn get() = true

    override fun build() = page(
        str(R.string.qr_code),
        app.column(0,
            QrView(app, Qr.encode(CodeText.qrText(code))).spaced(8),
            text(str(R.string.qr_note), palette.dim, 14f).spaced(16),
        ),
    )
}

// New phrases --------------------------------------------------------------

/**
 * Makes a new phrase with the phone's random number generator and hands it
 * to [ready]. A TON phrase takes a search, so it runs behind the busy screen.
 */
private fun MainActivity.newPhrase(ton: Boolean, count: Int, ready: (IntArray) -> Unit) {
    if (!ton) return ready(Phrase.newBip39(count, SecureRandom()))
    compute(
        getString(R.string.generating),
        work = { epoch -> Phrase.newTon(SecureRandom()) { Scrypt.epoch() != epoch } },
        discard = { it.wipe() },
        done = { result ->
            result.onSuccess(ready).onFailure { render() } // only a cancel can fail here
        },
    )
}

class GenerateScreen(app: MainActivity) : Screen(app) {
    override fun build(): View {
        val content = app.column(0, text(str(R.string.generate_question)).spaced(8))
        for (count in Format.WORD_COUNTS) {
            val label = str(R.string.generate_bip39, plural(R.plurals.words, count))
            content.addView(app.button(label, Kind.TONAL, palette) { create(false, count) }.spaced(12))
        }
        val ton = str(R.string.generate_ton, plural(R.plurals.words, 24))
        content.addView(app.button(ton, Kind.TONAL, palette) { create(true, 24) }.spaced(24))
        content.addView(text(str(R.string.generate_ton_note), palette.dim, 14f).spaced(8))
        return page(str(R.string.generate_title), content)
    }

    private fun create(ton: Boolean, count: Int) =
        app.newPhrase(ton, count) { app.push(NewPhraseScreen(app, it, ton)) }
}

/** Shows a newly generated phrase, ready to be encrypted. */
class NewPhraseScreen(app: MainActivity, private var indices: IntArray, private val ton: Boolean) : Screen(app) {
    override val keepScreenOn get() = true

    override fun build(): View {
        val grid = WordGrid(app, palette, indices.size, null)
        grid.show(Array(indices.size) { Words.list[indices[it]] }, -1, "", "", hidden = false)
        val content = app.column(0,
            text(str(R.string.generated_intro)),
            grid.spaced(16),
            note(Note(str(R.string.kind_valid, kind()), Tone.OK)).spaced(12),
            app.button(str(R.string.generate_another), Kind.PLAIN, palette, ::another).spaced(8),
        )
        val encrypt = app.button(str(R.string.home_encrypt), Kind.FILLED, palette) {
            val info = Note(str(R.string.kind_valid, kind()), Tone.OK)
            app.push(EncryptPasswordScreen(app, indices.copyOf(), info))
        }
        val title = str(R.string.new_phrase_title, plural(R.plurals.words, indices.size))
        return page(title, content, buttons(encrypt))
    }

    private fun kind() = if (ton) "TON" else "BIP39"

    private fun another() = app.newPhrase(ton, indices.size) {
        indices.wipe()
        indices = it
        app.render()
    }

    override fun wipe() = indices.wipe()
}

// Codes and decryption -----------------------------------------------------

/**
 * Typing a code: to decrypt it, or with [expected] to check a written copy.
 * [accept] gets the code once it is valid (or equal to [expected]).
 */
class CodeScreen(
    app: MainActivity,
    private val expected: String?,
    private val accept: (String) -> Unit,
) : Screen(app), CodeKeyboard.Actions {
    override val keepScreenOn get() = expected != null
    private val chars = StringBuilder()
    private var cursor = 0
    private var marks: Set<Int> = emptySet()
    private var note: Note? = null
    private var fix: Fix? = null
    private lateinit var view: CodeView
    private lateinit var counter: TextView
    private lateinit var problemView: TextView
    private lateinit var noteView: TextView
    private lateinit var fixButton: View

    override fun build(): View {
        view = CodeView(app, palette).apply {
            onTap = {
                cursor = it.coerceIn(0, chars.length)
                refresh()
            }
        }
        counter = text("", palette.dim, 14f)
        problemView = text("", palette.error, 15f)
        noteView = note(null)
        fixButton = app.button(str(R.string.fix), Kind.TONAL, palette, ::applyFix)
        val intro = if (expected == null) R.string.code_intro else R.string.verify_intro
        val title = if (expected == null) R.string.code_title else R.string.verify_title
        val content = app.column(0,
            text(str(intro)),
            view.spaced(16),
            counter.spaced(12),
            problemView.spaced(4),
            noteView.spaced(4),
            fixButton.spaced(8),
        )
        val page = page(str(title), content, keyboard = CodeKeyboard(app, palette, this))
        refresh()
        return page
    }

    /** The full length if it is known, and what is wrong with the first group. */
    private fun total(): Pair<Int?, String?> {
        if (expected != null) return expected.length to null
        return try {
            CodeText.expectedLength(chars.toString()) to null
        } catch (problem: CodeProblem) {
            null to message(problem)
        }
    }

    private fun refresh() {
        val (total, problem) = total()
        view.update(chars.toString(), total, cursor, marks)
        counter.text = if (total != null) {
            str(R.string.chars_of, chars.length, total)
        } else {
            plural(R.plurals.chars, chars.length)
        }
        problemView.text = problem ?: ""
        problemView.visibility = if (problem == null) View.GONE else View.VISIBLE
        noteView.text = note?.text ?: ""
        noteView.setTextColor(palette.tone(note))
        noteView.visibility = if (note == null) View.GONE else View.VISIBLE
        fixButton.visibility = if (fix == null) View.GONE else View.VISIBLE
    }

    private fun message(problem: CodeProblem) = when (problem) {
        is CodeProblem.TooShort -> str(R.string.code_short)
        is CodeProblem.WrongLength -> str(R.string.code_length, problem.expected, problem.actual)
        is CodeProblem.NewerVersion -> str(R.string.code_newer)
        is CodeProblem.NotACode -> str(R.string.code_foreign)
        is CodeProblem.Typo -> str(R.string.code_typos)
    }

    private fun edited() {
        marks = emptySet()
        note = null
        fix = null
        refresh()
    }

    override fun char(char: Char) {
        // The first group may have a typo, so only the longest code length
        // limits typing, not the length it implies.
        val limit = expected?.length ?: Format.LONGEST
        if (chars.length >= limit) {
            note = Note(str(R.string.code_complete), Tone.WARN)
            return refresh()
        }
        chars.insert(cursor, char)
        cursor++
        edited()
    }

    override fun backspace() {
        if (cursor == 0) return
        cursor--
        chars.deleteCharAt(cursor)
        edited()
    }

    override fun move(step: Int) {
        cursor = (cursor + step).coerceIn(0, chars.length)
        refresh()
    }

    override fun next() {
        marks = emptySet()
        fix = null
        val text = chars.toString()
        if (expected != null) {
            if (text == expected) return accept(text)
            marks = (0 until maxOf(text.length, expected.length))
                .filter { text.getOrNull(it) != expected.getOrNull(it) }.toSet()
            note = Note(app.resources.getQuantityString(R.plurals.verify_mismatch, marks.size, marks.size), Tone.ERROR)
            return refresh()
        }
        try {
            CodeText.parse(text)
            return accept(text)
        } catch (typo: CodeProblem.Typo) {
            val single = typo.fixes.singleOrNull()
            if (single != null) {
                fix = single
                val (position, replacement) = single
                val old = text.substring(position, position + replacement.length)
                marks = (position until position + replacement.length).toSet()
                val (line, group) = CodeText.place(position)
                note = Note(str(R.string.code_typo, line, group, old, replacement), Tone.WARN)
            } else {
                note = Note(str(R.string.code_typos), Tone.ERROR)
            }
        } catch (problem: CodeProblem) {
            note = Note(message(problem), Tone.ERROR)
        }
        refresh()
    }

    private fun applyFix() {
        val (position, replacement) = fix ?: return
        chars.replace(position, position + replacement.length, replacement)
        cursor = chars.length
        marks = emptySet()
        fix = null
        note = Note(str(R.string.fixed), Tone.OK)
        refresh()
    }

    override fun wipe() {
        for (i in chars.indices) chars.setCharAt(i, '0')
        chars.setLength(0)
        cursor = 0
    }
}

class DecryptPasswordScreen(app: MainActivity, private val code: String) : Screen(app) {
    private val field = app.passwordField(str(R.string.password), true, palette)
    private var shown = false
    private var note: Note? = null

    init {
        field.setOnEditorActionListener { _, _, _ ->
            submit()
            true
        }
    }

    override fun build(): View {
        (field.parent as? ViewGroup)?.removeView(field)
        field.setTextColor(palette.text)
        field.setHintTextColor(palette.dim)
        field.background = rounded(palette.surface, dp(12), dp(1), palette.outline)
        field.transformationMethod = if (shown) null else HiddenPassword
        val show = CheckBox(app).apply {
            text = str(R.string.show_password)
            textSize = 16f
            setTextColor(palette.text)
            isChecked = shown
            minHeight = dp(48)
            setOnCheckedChangeListener { _, checked ->
                shown = checked
                field.transformationMethod = if (checked) null else HiddenPassword
                field.setSelection(field.length())
            }
        }
        val content = app.column(0,
            text(str(R.string.password_intro_decrypt)),
            field.spaced(20),
            show.spaced(4),
            note(note).spaced(12),
        )
        return page(
            str(R.string.password_title_decrypt), content,
            buttons(app.button(str(R.string.decrypt), Kind.FILLED, palette, ::submit)),
        )
    }

    override fun focus(): EditText = field

    private fun submit() {
        if (field.length() == 0) {
            note = Note(str(R.string.type_password), Tone.WARN)
            return app.render()
        }
        if (!app.hasMemoryFor(CodeText.parse(code)[2].toInt() and 0xFF)) {
            note = Note(str(R.string.no_memory), Tone.ERROR)
            return app.render()
        }
        val chars = field.takePassword()
        val password = try {
            PasswordBytes.of(chars)
        } catch (e: BadPassword) {
            note = Note(str(R.string.bad_password), Tone.ERROR)
            return app.render()
        } finally {
            chars.wipe()
        }
        note = null
        app.compute(
            str(R.string.decrypting),
            work = { epoch ->
                try {
                    Cipher.decrypt(code, password, epoch)
                } finally {
                    password.wipe()
                }
            },
            discard = { it.wipe() },
            done = { result ->
                result.onSuccess { indices ->
                    app.home(PhraseScreen(app, indices))
                }.onFailure { error ->
                    note = when (error) {
                        is WrongPassword -> Note(str(R.string.wrong_password), Tone.ERROR)
                        is Scrypt.NoMemory, is OutOfMemoryError -> Note(str(R.string.no_memory), Tone.ERROR)
                        is Scrypt.Cancelled -> null
                        else -> Note(error.toString(), Tone.ERROR)
                    }
                    app.render()
                }
            },
        )
    }

    override fun wipe() {
        field.takePassword().wipe()
    }
}

class PhraseScreen(app: MainActivity, private val indices: IntArray) : Screen(app) {
    override val keepScreenOn get() = true
    private var shown = false
    private val kind = Phrase.kind(indices)

    override fun build(): View {
        val grid = WordGrid(app, palette, indices.size, null)
        grid.show(Array(indices.size) { Words.list[indices[it]] }, -1, "", "", !shown)
        val check = if (kind != null) {
            Note(str(R.string.kind_valid, kind), Tone.OK)
        } else {
            Note(str(R.string.kind_unknown_decrypt), Tone.WARN)
        }
        val content = app.column(0,
            text(str(R.string.phrase_intro)),
            grid.spaced(16),
            note(check).spaced(12),
        )
        val toggle = app.button(str(if (shown) R.string.hide_words else R.string.show_words), Kind.TONAL, palette) {
            shown = !shown
            app.render()
        }
        return page(
            str(R.string.phrase_title), content,
            buttons(toggle, app.button(str(R.string.done), Kind.FILLED, palette) { app.reset() }),
        )
    }

    override fun back() = app.reset()

    override fun wipe() = indices.wipe()
}
