// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

import android.annotation.SuppressLint
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Typeface
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.RelativeSizeSpan
import android.util.TypedValue
import android.view.Gravity
import android.view.HapticFeedbackConstants
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.min

/** Numbered words in three columns. [onTap] makes the cells selectable. */
class WordGrid(
    context: Context,
    private val palette: Palette,
    count: Int,
    onTap: ((Int) -> Unit)?,
) : LinearLayout(context) {
    private val cells = ArrayList<TextView>()

    init {
        orientation = VERTICAL
        for (row in 0 until (count + COLUMNS - 1) / COLUMNS) {
            val line = LinearLayout(context).apply { isBaselineAligned = false }
            for (column in 0 until COLUMNS) {
                val index = row * COLUMNS + column
                val cell = TextView(context).apply {
                    gravity = Gravity.CENTER_VERTICAL
                    isSingleLine = true
                    setPadding(context.dp(10), 0, context.dp(6), 0)
                    setAutoSizeTextTypeUniformWithConfiguration(11, 17, 1, TypedValue.COMPLEX_UNIT_SP)
                }
                if (index < count) {
                    cells += cell
                    if (onTap != null) cell.setOnClickListener { onTap(index) }
                } else {
                    cell.visibility = INVISIBLE
                }
                line.addView(cell, LayoutParams(0, context.dp(44), 1f).margins(
                    top = context.dp(2), bottom = context.dp(2), start = context.dp(2), end = context.dp(2),
                ))
            }
            addView(line, matchWrap())
        }
    }

    /**
     * Shows [words]; [current] is the cell being typed (or -1), with
     * [typed] letters and a dimmed [ghost] completion. [hidden] masks the
     * finished words of the other cells.
     */
    fun show(words: Array<String>, current: Int, typed: String, ghost: String, hidden: Boolean) {
        for ((i, cell) in cells.withIndex()) {
            val word = words[i]
            val text = SpannableStringBuilder()
            text.append("${i + 1}  ", ForegroundColorSpan(palette.dim), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            text.setSpan(RelativeSizeSpan(0.75f), 0, text.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            var color = palette.text
            when {
                i == current -> {
                    color = palette.onAccentContainer
                    // Hidden, the letters typed show as dots, one for each.
                    text.append(if (hidden) "•".repeat(typed.length) else typed)
                    text.append("|", ForegroundColorSpan(palette.accent), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    if (!hidden) {
                        text.append(ghost, ForegroundColorSpan(palette.outline), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    }
                }
                word.isEmpty() -> text.append("_____", ForegroundColorSpan(palette.dim), Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                hidden -> {
                    if (!Words.isWord(word)) color = palette.error
                    text.append("••••••", ForegroundColorSpan(if (Words.isWord(word)) palette.dim else palette.error),
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
                !Words.isWord(word) -> {
                    color = palette.error
                    text.append(word)
                }
                else -> text.append(word)
            }
            cell.text = text
            cell.setTextColor(color)
            cell.typeface = if (i == current) MEDIUM else Typeface.DEFAULT
            cell.background = if (i == current) {
                rounded(palette.accentContainer, context.dp(10))
            } else {
                pressable(rounded(palette.surface, context.dp(10)), palette)
            }
        }
    }

    private companion object {
        const val COLUMNS = 3
    }
}

/**
 * A code drawn as on paper: numbered lines of four dash-separated groups.
 * Characters still to type show as underscores. The cursor is a line
 * between characters, as in a text field; [onTap] gets its new place.
 */
class CodeView(context: Context, private val palette: Palette) : View(context) {
    private var code = ""
    private var total: Int? = null
    private var cursor: Int? = null
    private var marks: Set<Int> = emptySet()
    private var color = palette.text
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG).apply { typeface = Typeface.MONOSPACE }
    private val caret = Paint(Paint.ANTI_ALIAS_FLAG)
    private val bold = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
    private var charWidth = 0f
    private var lineHeight = 0f
    var onTap: ((Int) -> Unit)? = null
    var maxTextSp = 30f

    fun update(code: String, total: Int?, cursor: Int?, marks: Set<Int>, color: Int = palette.text) {
        this.code = code
        this.total = total
        this.cursor = cursor
        this.marks = marks
        this.color = color
        contentDescription = CodeText.lines(code).joinToString(" ")
        requestLayout()
        invalidate()
    }

    private fun length(): Int {
        val full = total
        var length = max(max(full ?: 0, code.length), 1)
        val at = cursor
        if (at != null && !(full != null && at >= full)) length = max(length, at + 1) // room for the cursor
        return length
    }

    private fun rows() = (length() + SPAN - 1) / SPAN

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val width = MeasureSpec.getSize(widthMeasureSpec)
        paint.textSize = 100f
        val perPixel = paint.measureText("0") / 100f
        val fit = width / (COLUMNS * perPixel)
        val most = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_SP, maxTextSp, resources.displayMetrics)
        paint.textSize = min(fit, most)
        charWidth = paint.measureText("0")
        lineHeight = paint.fontSpacing * 1.3f
        setMeasuredDimension(width, ceil(rows() * lineHeight).toInt())
    }

    override fun onDraw(canvas: Canvas) {
        val left = (width - COLUMNS * charWidth) / 2
        val metrics = paint.fontMetrics
        val textHeight = metrics.descent - metrics.ascent
        val length = length()
        for (row in 0 until rows()) {
            val baseline = row * lineHeight + (lineHeight - textHeight) / 2 - metrics.ascent
            paint.color = palette.dim
            canvas.drawText((row + 1).toString().padStart(2), left, baseline, paint)
        }
        for (position in 0 until length) {
            val row = position / SPAN
            val offset = position % SPAN
            val x = left + (NUMBER + offset + offset / Format.GROUP) * charWidth
            val baseline = row * lineHeight + (lineHeight - textHeight) / 2 - metrics.ascent
            val char = if (position < code.length) code[position].toString() else "_"
            paint.color = when {
                position in marks -> palette.error
                position >= code.length -> palette.dim
                else -> color
            }
            paint.typeface = if (position < code.length) bold else Typeface.MONOSPACE
            canvas.drawText(char, x, baseline, paint)
            if (offset % Format.GROUP == Format.GROUP - 1 && offset < SPAN - 1 && position < length - 1) {
                paint.color = palette.dim
                paint.typeface = Typeface.MONOSPACE
                canvas.drawText("-", x + charWidth, baseline, paint)
            }
        }
        val at = cursor ?: return
        // Right after the character before the cursor, or before the first.
        val position = max(at - 1, 0)
        val offset = position % SPAN
        val x = left + (NUMBER + offset + offset / Format.GROUP) * charWidth + if (at > 0) charWidth else 0f
        val top = position / SPAN * lineHeight + (lineHeight - textHeight) / 2
        val half = resources.displayMetrics.density
        caret.color = palette.accent
        canvas.drawRect(x - half, top, x + half, top + textHeight, caret)
    }

    @SuppressLint("ClickableViewAccessibility") // performClick is called on ACTION_UP
    override fun onTouchEvent(event: MotionEvent): Boolean {
        val tap = onTap ?: return false
        if (event.action == MotionEvent.ACTION_UP) {
            val left = (width - COLUMNS * charWidth) / 2
            val row = (event.y / lineHeight).toInt().coerceIn(0, rows() - 1)
            val column = floor((event.x - left) / charWidth).toInt() - NUMBER
            // A tap on a character puts the cursor right after it, so Erase
            // takes that very character; on the line number, at the start.
            val offset = if (column < 0) {
                0
            } else {
                val group = (column / (Format.GROUP + 1)).coerceIn(0, Format.LINE_GROUPS - 1)
                val within = (column - group * (Format.GROUP + 1)).coerceIn(0, Format.GROUP - 1)
                group * Format.GROUP + within + 1
            }
            tap(row * SPAN + offset)
            performClick()
        }
        return true
    }

    override fun performClick(): Boolean = super.performClick()

    private companion object {
        const val SPAN = Format.GROUP * Format.LINE_GROUPS
        const val NUMBER = 4 // a line number of two digits, then two spaces
        const val COLUMNS = NUMBER + SPAN + Format.LINE_GROUPS - 1
    }
}

/** A QR code, dark on white whatever the theme, with the standard quiet zone. */
class QrView(context: Context, private val modules: Array<BooleanArray>) : View(context) {
    private val paint = Paint().apply { color = Color.BLACK }

    override fun onMeasure(widthMeasureSpec: Int, heightMeasureSpec: Int) {
        val width = MeasureSpec.getSize(widthMeasureSpec)
        setMeasuredDimension(width, width)
    }

    override fun onDraw(canvas: Canvas) {
        // Whole pixels per module keep the edges sharp.
        val count = modules.size + 2 * QUIET
        val module = min(width, height) / count
        val side = module * count
        val left = (width - side) / 2f
        val top = (height - side) / 2f
        paper.color = Color.WHITE
        canvas.drawRect(left, top, left + side, top + side, paper)
        for ((r, row) in modules.withIndex()) {
            for ((c, dark) in row.withIndex()) {
                if (!dark) continue
                val x = left + (QUIET + c) * module
                val y = top + (QUIET + r) * module
                canvas.drawRect(x, y, x + module, y + module, paint)
            }
        }
    }

    private val paper = Paint()

    private companion object {
        const val QUIET = 4
    }
}

/** Rows of keys on the keyboard's background. */
open class KeyPad(context: Context, protected val palette: Palette) : LinearLayout(context) {
    init {
        orientation = VERTICAL
        setBackgroundColor(palette.keyboard)
        setPadding(context.dp(3), context.dp(4), context.dp(3), context.dp(6))
    }

    protected fun row(height: Int = 50): LinearLayout {
        val row = LinearLayout(context).apply {
            gravity = Gravity.CENTER_VERTICAL
            isBaselineAligned = false
        }
        addView(row, LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, context.dp(height)))
        return row
    }

    protected fun LinearLayout.space(weight: Float) =
        addView(View(context), LayoutParams(0, 1, weight))

    private fun keyParams(weight: Float) = LayoutParams(0, ViewGroup.LayoutParams.MATCH_PARENT, weight).margins(
        top = context.dp(3), bottom = context.dp(3), start = context.dp(3), end = context.dp(3),
    )

    private fun View.tap(action: () -> Unit) = setOnClickListener {
        it.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
        action()
    }

    protected fun LinearLayout.key(
        text: String,
        weight: Float = 1f,
        special: Boolean = false,
        action: () -> Unit,
    ): Button {
        val key = Button(context).apply {
            this.text = text
            isAllCaps = false
            stateListAnimator = null
            minHeight = 0
            minimumHeight = 0
            minWidth = 0
            minimumWidth = 0
            setPadding(0, 0, 0, 0)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, if (text.length == 1) 21f else 16f)
            setTextColor(palette.keyText)
            background = pressable(rounded(if (special) palette.keySpecial else palette.key, context.dp(8)), palette)
            tap(action)
        }
        addView(key, keyParams(weight))
        return key
    }

    protected fun LinearLayout.iconKey(
        icon: Int,
        description: Int,
        weight: Float,
        action: () -> Unit,
    ): ImageButton {
        val key = ImageButton(context).apply {
            setImageResource(icon)
            imageTintList = ColorStateList.valueOf(palette.keyText)
            contentDescription = context.getString(description)
            background = pressable(rounded(palette.keySpecial, context.dp(8)), palette)
            tap(action)
        }
        addView(key, keyParams(weight))
        return key
    }

    protected fun View.enable(on: Boolean) {
        isEnabled = on
        alpha = if (on) 1f else 0.3f
    }
}

/** The keyboard for seed words: only letters that lead to a BIP39 word work. */
class WordKeyboard(context: Context, palette: Palette, private val actions: Actions) : KeyPad(context, palette) {
    interface Actions {
        fun letter(char: Char)
        fun backspace()
        fun clear()
        fun pick(word: String)
        fun move(step: Int)
        fun next()
    }

    private val letters = HashMap<Char, Button>()
    private val suggestions: LinearLayout = row(46)
    private val nextKey: Button

    init {
        suggestions.setPadding(context.dp(3), 0, context.dp(3), 0)
        for (line in listOf("qwertyuiop", "asdfghjkl", "zxcvbnm")) {
            val row = row()
            when (line.length) {
                9 -> row.space(0.5f)
                7 -> row.space(1.5f)
            }
            for (char in line) letters[char] = row.key(char.toString()) { actions.letter(char) }
            when (line.length) {
                9 -> row.space(0.5f)
                7 -> row.iconKey(R.drawable.ic_backspace, R.string.key_delete, 1.5f) { actions.backspace() }
                    .setOnLongClickListener {
                        it.performHapticFeedback(HapticFeedbackConstants.LONG_PRESS)
                        actions.clear()
                        true
                    }
            }
        }
        val bottom = row()
        bottom.iconKey(R.drawable.ic_left, R.string.key_left, 1.5f) { actions.move(-1) }
        nextKey = bottom.key(context.getString(R.string.key_next), 7f, special = true) { actions.next() }
        bottom.iconKey(R.drawable.ic_right, R.string.key_right, 1.5f) { actions.move(1) }
    }

    /** [matches] are the words that start with what is typed. */
    fun update(enabled: (Char) -> Boolean, matches: List<String>, nextLabel: String, ready: Boolean) {
        for ((char, key) in letters) key.enable(enabled(char))
        suggestions.removeAllViews()
        for (word in matches.take(SHOWN)) {
            val chip = TextView(context).apply {
                text = word
                gravity = Gravity.CENTER
                isSingleLine = true
                typeface = MEDIUM
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
                setTextColor(palette.text)
                background = pressable(rounded(palette.key, context.dp(18)), palette)
                setOnClickListener {
                    it.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP)
                    actions.pick(word)
                }
            }
            suggestions.addView(chip, LayoutParams(0, context.dp(38), 1f).margins(start = context.dp(3), end = context.dp(3)))
        }
        if (matches.size > SHOWN) {
            suggestions.addView(TextView(context).apply {
                text = context.getString(R.string.more_words, matches.size - SHOWN)
                gravity = Gravity.CENTER
                setTextColor(palette.dim)
                setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            }, LayoutParams(context.dp(44), ViewGroup.LayoutParams.MATCH_PARENT))
        }
        nextKey.text = nextLabel
        nextKey.typeface = if (ready) MEDIUM else Typeface.DEFAULT
        nextKey.setTextColor(if (ready) palette.onAccent else palette.keyText)
        nextKey.background = pressable(
            rounded(if (ready) palette.accent else palette.keySpecial, context.dp(8)), palette,
        )
    }

    private companion object {
        const val SHOWN = 3
    }
}

/** The keyboard for codes: the 32 characters of Crockford's base32. */
class CodeKeyboard(context: Context, palette: Palette, private val actions: Actions) : KeyPad(context, palette) {
    interface Actions {
        fun char(char: Char)
        fun backspace()
        fun move(step: Int)
        fun next()
    }

    init {
        // QWERTY order without I, L, O and U, which codes never use.
        val layout = listOf("1234567890" to 0f, "QWERTYP" to 1.5f, "ASDFGHJK" to 1f, "ZXCVBNM" to 1.5f)
        for ((line, side) in layout) {
            val row = row()
            if (side > 0) row.space(side)
            for (char in line) row.key(char.toString()) { actions.char(char) }
            when {
                line == "ZXCVBNM" ->
                    row.iconKey(R.drawable.ic_backspace, R.string.key_delete, 1.5f) { actions.backspace() }
                side > 0 -> row.space(side)
            }
        }
        val bottom = row()
        bottom.iconKey(R.drawable.ic_left, R.string.key_left, 1.5f) { actions.move(-1) }
        bottom.iconKey(R.drawable.ic_right, R.string.key_right, 1.5f) { actions.move(1) }
        bottom.key(context.getString(R.string.key_next), 7f, special = true) { actions.next() }
    }
}
