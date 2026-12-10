// Copyright (c) 2026 Vitaliy Pavlov
// SPDX-License-Identifier: MIT
package dev.cryptopass

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.res.ColorStateList
import android.graphics.Typeface
import android.graphics.drawable.Drawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.net.Uri
import android.text.InputType
import android.text.SpannableString
import android.text.Spanned
import android.text.TextPaint
import android.text.TextUtils
import android.text.method.LinkMovementMethod
import android.text.method.PasswordTransformationMethod
import android.text.style.ClickableSpan
import android.util.AttributeSet
import android.util.TypedValue
import android.view.LayoutInflater
import android.view.ActionMode
import android.view.Gravity
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.view.autofill.AutofillValue
import android.view.inputmethod.EditorInfo
import android.widget.Button
import android.widget.EditText
import android.widget.ImageButton
import android.widget.LinearLayout
import android.widget.TextView
import kotlin.math.roundToInt

/** Colours of the current theme: the system's dynamic colours, light or dark. */
class Palette(context: Context) {
    val background = context.getColor(R.color.background)
    val surface = context.getColor(R.color.surface)
    val text = context.getColor(R.color.text)
    val dim = context.getColor(R.color.text_dim)
    val outline = context.getColor(R.color.outline)
    val accent = context.getColor(R.color.accent)
    val onAccent = context.getColor(R.color.on_accent)
    val accentContainer = context.getColor(R.color.accent_container)
    val onAccentContainer = context.getColor(R.color.on_accent_container)
    val keyboard = context.getColor(R.color.keyboard)
    val key = context.getColor(R.color.key)
    val keySpecial = context.getColor(R.color.key_special)
    val keyText = context.getColor(R.color.key_text)
    val error = context.getColor(R.color.error)
    val ok = context.getColor(R.color.ok)
    val warn = context.getColor(R.color.warn)

    fun tone(note: Note?) = when (note?.tone) {
        Tone.OK -> ok
        Tone.WARN -> warn
        Tone.ERROR -> error
        null -> text
    }

    /** Translucent text colour for ripples. */
    val ripple = (text and 0x00FFFFFF) or 0x33000000
}

/** What a message means, which picks its colour. */
enum class Tone { OK, WARN, ERROR }

/** A message under a form. */
class Note(val text: CharSequence, val tone: Tone)

val MEDIUM: Typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)

fun Context.dp(value: Float): Int =
    TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value, resources.displayMetrics).roundToInt()

fun Context.dp(value: Int): Int = dp(value.toFloat())

fun rounded(color: Int, radius: Int, strokeWidth: Int = 0, strokeColor: Int = 0) =
    GradientDrawable().apply {
        setColor(color)
        cornerRadius = radius.toFloat()
        if (strokeWidth > 0) setStroke(strokeWidth, strokeColor)
    }

fun pressable(content: Drawable, palette: Palette): Drawable =
    RippleDrawable(ColorStateList.valueOf(palette.ripple), content, null)

fun matchWrap(weight: Float = 0f) =
    LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, weight)

fun LinearLayout.LayoutParams.margins(top: Int = 0, bottom: Int = 0, start: Int = 0, end: Int = 0) = apply {
    topMargin = top
    bottomMargin = bottom
    marginStart = start
    marginEnd = end
}

fun Context.column(padding: Int = 0, vararg children: View?): LinearLayout = LinearLayout(this).apply {
    orientation = LinearLayout.VERTICAL
    setPadding(padding, padding, padding, padding)
    for (child in children) if (child != null) addView(child)
}

fun Context.label(text: CharSequence, color: Int, size: Float = 16f, typeface: Typeface? = null) =
    TextView(this).apply {
        this.text = text
        setTextColor(color)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, size)
        setLineSpacing(0f, 1.15f)
        if (typeface != null) this.typeface = typeface
    }

/**
 * Makes [REPO_URL] in the text a link that opens the project's page in the
 * browser. Leaving for the browser erases everything, like any leaving, so
 * links go only on screens that hold nothing typed.
 */
fun TextView.linkRepo(color: Int) {
    val value = text.toString()
    val start = value.indexOf(REPO_URL)
    if (start < 0) return
    val link = object : ClickableSpan() {
        override fun onClick(widget: View) {
            try {
                widget.context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://$REPO_URL")))
            } catch (_: ActivityNotFoundException) {
                // No browser: the address stays readable on the screen.
            }
        }

        override fun updateDrawState(paint: TextPaint) {
            paint.color = color
            paint.isUnderlineText = true
        }
    }
    text = SpannableString(value).apply {
        setSpan(link, start, start + REPO_URL.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
    }
    movementMethod = LinkMovementMethod.getInstance()
}

enum class Kind { FILLED, TONAL, PLAIN }

fun Context.button(text: CharSequence, kind: Kind, palette: Palette, onClick: () -> Unit) =
    Button(this).apply {
        this.text = text
        isAllCaps = false
        stateListAnimator = null
        typeface = MEDIUM
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
        minHeight = dp(52)
        minimumHeight = dp(52)
        minWidth = 0
        minimumWidth = 0
        setPadding(dp(24), 0, dp(24), 0)
        val (back, front) = when (kind) {
            Kind.FILLED -> palette.accent to palette.onAccent
            Kind.TONAL -> palette.accentContainer to palette.onAccentContainer
            Kind.PLAIN -> 0 to palette.accent
        }
        background = pressable(rounded(back, dp(26)), palette)
        setTextColor(front)
        setOnClickListener { onClick() }
    }

/** The bar on top of a screen: back arrow, title, an optional action. */
fun Context.topBar(title: CharSequence, palette: Palette, onBack: (() -> Unit)?, action: View? = null) =
    LinearLayout(this).apply {
        orientation = LinearLayout.HORIZONTAL
        isBaselineAligned = false
        gravity = Gravity.CENTER_VERTICAL
        minimumHeight = dp(64)
        setPadding(dp(4), 0, dp(8), 0)
        if (onBack != null) {
            addView(ImageButton(context).apply {
                setImageResource(R.drawable.ic_back)
                imageTintList = ColorStateList.valueOf(palette.text)
                background = pressable(rounded(0, dp(24)), palette)
                contentDescription = context.getString(R.string.back)
                setOnClickListener { onBack() }
            }, LinearLayout.LayoutParams(dp(48), dp(48)))
        } else {
            addView(View(context), LinearLayout.LayoutParams(dp(16), 1))
        }
        addView(label(title, palette.text, 20f, MEDIUM).apply {
            // A long title gets smaller before it is cut short.
            isSingleLine = true
            ellipsize = TextUtils.TruncateAt.END
            gravity = Gravity.CENTER_VERTICAL
            setAutoSizeTextTypeUniformWithConfiguration(13, 20, 1, TypedValue.COMPLEX_UNIT_SP)
            setPadding(dp(8), 0, dp(8), 0)
        }, LinearLayout.LayoutParams(0, dp(48), 1f))
        if (action != null) addView(action)
    }

/**
 * Password dots without the last character shown for a moment, which
 * Android does when "Show passwords" is on in the system settings. Being a
 * PasswordTransformationMethod, the field still counts as a password field.
 */
object HiddenPassword : PasswordTransformationMethod() {
    override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {}
}

/** Refuses the copy, cut and paste menus. */
private object NoActions : ActionMode.Callback {
    override fun onCreateActionMode(mode: ActionMode, menu: Menu) = false
    override fun onPrepareActionMode(mode: ActionMode, menu: Menu) = false
    override fun onActionItemClicked(mode: ActionMode, item: MenuItem) = false
    override fun onDestroyActionMode(mode: ActionMode) {}
}

/**
 * An EditText that autofill never touches. Since Android 14 the system
 * starts autofill for every password field, even one marked as not
 * important for autofill; a view whose autofill type is NONE is skipped.
 * So no password manager can fill the field, nor offer to save what was
 * typed into it.
 */
class SecretField(context: Context, attrs: AttributeSet?) : EditText(context, attrs) {
    override fun getAutofillType() = AUTOFILL_TYPE_NONE

    override fun getAutofillValue(): AutofillValue? = null

    override fun autofill(value: AutofillValue?) {}

    /**
     * The clipboard is off in both directions, also for keyboard shortcuts
     * such as Ctrl+C while the password is shown, which skip the menus.
     */
    override fun onTextContextMenuItem(id: Int): Boolean = when (id) {
        android.R.id.copy, android.R.id.cut, android.R.id.paste, android.R.id.pasteAsPlainText,
        android.R.id.shareText, android.R.id.autofill,
        -> true // refused
        else -> super.onTextContextMenuItem(id)
    }
}

/**
 * A password field on the system keyboard, which accepts any Unicode. The
 * keyboard is asked not to learn or suggest, autofill and the copy menu are
 * off, and the text is never saved with the activity's state.
 */
@SuppressLint("InflateParams") // the screen gives the field its layout parameters
fun Context.passwordField(hint: CharSequence, last: Boolean, palette: Palette) =
    // From XML, the only way to set allowUndo="false": no undo history keeps
    // copies of the password.
    (LayoutInflater.from(this).inflate(R.layout.secret_field, null) as SecretField).apply {
    inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
    imeOptions = EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING or EditorInfo.IME_FLAG_NO_EXTRACT_UI or
        EditorInfo.IME_FLAG_NO_FULLSCREEN or (if (last) EditorInfo.IME_ACTION_DONE else EditorInfo.IME_ACTION_NEXT)
    importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    isSaveEnabled = false
    isLongClickable = false
    customSelectionActionModeCallback = NoActions
    customInsertionActionModeCallback = NoActions
    transformationMethod = HiddenPassword
    typeface = Typeface.DEFAULT // a password field would switch to monospace
    isSingleLine = true
    this.hint = hint
    setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
    setTextColor(palette.text)
    setHintTextColor(palette.dim)
    background = rounded(palette.surface, dp(12), dp(1), palette.outline)
    setPadding(dp(16), dp(14), dp(16), dp(14))
}

/**
 * Takes the password out of a field: the characters come back in an array
 * the caller wipes, and the field's own buffer is overwritten, then emptied.
 * Copies kept by the keyboard app and by Android's text system are out of
 * the app's reach.
 */
fun EditText.takePassword(): CharArray {
    val editable = text
    val chars = CharArray(editable.length)
    TextUtils.getChars(editable, 0, editable.length, chars, 0)
    editable.replace(0, editable.length, " ".repeat(editable.length))
    editable.clear()
    return chars
}

/** Compares two fields without turning either into a String. */
fun sameText(a: CharSequence, b: CharSequence): Boolean {
    if (a.length != b.length) return false
    for (i in a.indices) if (a[i] != b[i]) return false
    return true
}
