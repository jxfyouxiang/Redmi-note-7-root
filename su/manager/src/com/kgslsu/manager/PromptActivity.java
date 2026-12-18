package com.kgslsu.manager;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.graphics.Typeface;
import android.os.Bundle;
import android.util.Log;
import android.util.TypedValue;
import android.view.ViewGroup;
import android.widget.CheckBox;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.IOException;
import java.util.Map;

/**
 * The one and only Activity of the manager.
 *
 * Started explicitly by the root daemon with the string extra "token":
 *   am start -n com.kgslsu.manager/.PromptActivity  (extra token=32 hex, flag 0x10000000)
 *
 * It reads /data/local/tmp/kgslsu/req.&lt;token&gt; and shows a dialog-style
 * approval prompt. "允许" writes allow (plus remember=1 when the checkbox is
 * ticked), "拒绝"/Back/cancel/destroy-without-decision writes deny. Exactly one
 * answer is written per Activity instance; the member flag "answered" enforces
 * that.
 *
 * NOTE: this class deliberately implements the dialog listener interfaces
 * itself instead of using anonymous inner classes. build-tools 29.0.3's d8
 * 1.5.13 crashes (NullPointerException in DexString) on the anonymous classes
 * emitted by javac 25, while plain top-level classes dex fine.
 */
public final class PromptActivity extends Activity
        implements DialogInterface.OnClickListener, DialogInterface.OnCancelListener {

    private static final String TAG = "KgslsuPrompt";
    private static final String EXTRA_TOKEN = "token";

    /** Keep the dialog readable; the full value is still kept in the request map. */
    private static final int MAX_COMMAND_DISPLAY = 2000;

    /**
     * Write-once guard: set (on the UI thread) before the first answer is
     * attempted and never cleared. Button handlers, the cancel listener, the
     * Back fallback and onDestroy all funnel through answer().
     */
    private boolean answered;

    private String token;
    private AlertDialog dialog;
    private CheckBox rememberBox;
    /** True while the "无效请求" dialog is showing (its buttons just finish). */
    private boolean invalidDialog;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // The Activity is a floating dialog; a stray tap outside must not
        // silently decide the request.
        setFinishOnTouchOutside(false);

        token = readTokenExtra();
        if (!RequestFiles.isValidToken(token)) {
            showInvalidRequest(getString(R.string.invalid_token_message));
            return;
        }

        Map<String, String> request =
                RequestFiles.readRequest(RequestFiles.DEFAULT_DIR, token);
        if (request.isEmpty()) {
            // The token is well formed, so the daemon can still be answered.
            // Treat a missing/empty/unparsable request as an immediate deny.
            answered = true;
            writeDenyQuietly("deny after missing request failed");
            showInvalidRequest(getString(R.string.invalid_request_message));
            return;
        }

        showPrompt(request);
    }

    private String readTokenExtra() {
        try {
            if (getIntent() == null) {
                return null;
            }
            return getIntent().getStringExtra(EXTRA_TOKEN);
        } catch (RuntimeException e) {
            // e.g. the extra was supplied as a non-string type
            Log.w(TAG, "bad token extra", e);
            return null;
        }
    }

    private void showPrompt(Map<String, String> request) {
        invalidDialog = false;

        rememberBox = new CheckBox(this);
        rememberBox.setText(R.string.remember_uid);
        // Default must be unchecked (do not remember).
        rememberBox.setChecked(false);

        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        int padH = dp(20);
        content.setPadding(padH, dp(4), padH, dp(4));

        addField(content, getString(R.string.field_uid, valueOrUnknown(request, "uid")), false);
        addField(content, getString(R.string.field_pid, valueOrUnknown(request, "pid")), false);

        // The current daemon writes an extra "package=" line (not required by
        // the minimum protocol). Show it when present, it helps the user decide.
        String pkg = request.get("package");
        if (pkg != null && !pkg.isEmpty()) {
            addField(content, getString(R.string.field_package, pkg), false);
        }

        addField(content, getString(R.string.field_process, valueOrUnknown(request, "process")), false);
        addField(content, getString(R.string.field_shell, valueOrUnknown(request, "shell")), false);

        String command = request.get("command");
        String commandText;
        if (command == null || command.isEmpty()) {
            commandText = getString(R.string.interactive_shell);
        } else if (command.length() > MAX_COMMAND_DISPLAY) {
            commandText = command.substring(0, MAX_COMMAND_DISPLAY)
                    + getString(R.string.command_truncated, command.length());
        } else {
            commandText = command;
        }
        addField(content, getString(R.string.field_command, commandText), true);

        LinearLayout.LayoutParams checkParams = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        checkParams.topMargin = dp(12);
        content.addView(rememberBox, checkParams);

        AlertDialog.Builder builder = newDialogBuilder();
        builder.setTitle(R.string.dialog_title);
        builder.setView(content);
        builder.setCancelable(true);
        builder.setPositiveButton(R.string.allow, new AllowClick(this));
        builder.setNegativeButton(R.string.deny, new DenyClick(this));
        builder.setOnCancelListener(this);

        dialog = builder.create();
        dialog.setCanceledOnTouchOutside(false);
        dialog.show();
    }

    /** Shows the "无效请求" dialog; OK, Back or cancel just closes the Activity. */
    private void showInvalidRequest(String message) {
        invalidDialog = true;
        AlertDialog.Builder builder = newDialogBuilder();
        builder.setTitle(R.string.invalid_title);
        builder.setMessage(message);
        builder.setCancelable(true);
        builder.setPositiveButton(R.string.ok, this);
        builder.setOnCancelListener(this);
        dialog = builder.create();
        dialog.setCanceledOnTouchOutside(false);
        dialog.show();
    }

    /** AlertDialog button click for both dialogs. */
    @Override
    public void onClick(DialogInterface d, int which) {
        Log.i(TAG, "dialog onClick which=" + which + " invalid=" + invalidDialog);
        if (invalidDialog) {
            finish();
            return;
        }
        if (which == DialogInterface.BUTTON_POSITIVE) {
            answer(true, rememberBox != null && rememberBox.isChecked());
        } else {
            answer(false, false);
        }
    }

    private void onAllowClicked() {
        answer(true, rememberBox != null && rememberBox.isChecked());
    }

    private void onDenyClicked() {
        answer(false, false);
    }

    private static final class AllowClick implements DialogInterface.OnClickListener {
        private final PromptActivity a;

        AllowClick(PromptActivity a) {
            this.a = a;
        }

        @Override
        public void onClick(DialogInterface d, int which) {
            Log.i(TAG, "positive(允许) clicked which=" + which);
            a.onAllowClicked();
        }
    }

    private static final class DenyClick implements DialogInterface.OnClickListener {
        private final PromptActivity a;

        DenyClick(PromptActivity a) {
            this.a = a;
        }

        @Override
        public void onClick(DialogInterface d, int which) {
            Log.i(TAG, "negative(拒绝) clicked which=" + which);
            a.onDenyClicked();
        }
    }

    /** AlertDialog cancel (Back key, cancel()) for both dialogs. */
    @Override
    public void onCancel(DialogInterface d) {
        if (invalidDialog) {
            finish();
        } else {
            // Back key or programmatic cancel() counts as deny.
            answer(false, false);
        }
    }

    /**
     * Single decision funnel. The guard is set before any I/O, so a button
     * click, a cancel callback, a Back fallback and onDestroy can never produce
     * more than one answer for this Activity instance.
     */
    private void answer(boolean allow, boolean remember) {
        if (answered) {
            return;
        }
        answered = true;

        boolean written = false;
        if (RequestFiles.isValidToken(token)) {
            try {
                RequestFiles.writeAnswer(RequestFiles.DEFAULT_DIR, token, allow, remember);
                written = true;
            } catch (IOException e) {
                Log.w(TAG, "write answer failed", e);
            }
        }
        if (!written) {
            Toast.makeText(this, R.string.write_answer_failed, Toast.LENGTH_LONG).show();
        }

        if (dialog != null && dialog.isShowing()) {
            dialog.dismiss();
        }
        finish();
    }

    /**
     * Fallback for Back when the dialog window did not consume the key. The
     * AlertDialog itself is cancelable, so normally its cancel listener runs
     * answer(false, false) first and this is a no-op.
     */
    @Override
    public void onBackPressed() {
        if (invalidDialog) {
            finish();
            return;
        }
        answer(false, false);
        super.onBackPressed();
    }

    /**
     * Destroyed without a decision (e.g. removed from Recents, noHistory
     * finish, task torn down, but not a normal finish() after answer()): deny.
     */
    @Override
    protected void onDestroy() {
        if (!answered) {
            answered = true;
            if (RequestFiles.isValidToken(token)) {
                writeDenyQuietly("deny on destroy failed");
            }
        }
        if (dialog != null && dialog.isShowing()) {
            dialog.dismiss();
        }
        super.onDestroy();
    }

    private void writeDenyQuietly(String logMessage) {
        try {
            RequestFiles.writeAnswer(RequestFiles.DEFAULT_DIR, token, false, false);
        } catch (IOException e) {
            Log.w(TAG, logMessage, e);
        }
    }

    /**
     * Explicit platform AlertDialog theme so the dialog looks right regardless
     * of what alertDialogTheme the host Activity theme resolves to. The
     * Activity's own window is transparent (see res/values/styles.xml).
     */
    private AlertDialog.Builder newDialogBuilder() {
        return new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert);
    }

    private String valueOrUnknown(Map<String, String> request, String key) {
        String value = request.get(key);
        if (value == null || value.isEmpty()) {
            return getString(R.string.unknown);
        }
        return value;
    }

    private void addField(LinearLayout parent, CharSequence text, boolean monospace) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(TypedValue.COMPLEX_UNIT_SP, 15);
        view.setLineSpacing(0f, 1.15f);
        if (monospace) {
            view.setTypeface(Typeface.MONOSPACE);
        }
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(6);
        parent.addView(view, params);
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, value,
                getResources().getDisplayMetrics()));
    }
}
