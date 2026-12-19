/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Bundle;
import android.text.InputType;
import android.widget.Toast;

import androidx.preference.Preference;
import androidx.preference.PreferenceFragmentCompat;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;

import java.text.DateFormat;
import java.util.Date;

import nodomain.freeyourgadget.gadgetbridge.R;
import nodomain.freeyourgadget.gadgetbridge.activities.AbstractPreferenceFragment;
import nodomain.freeyourgadget.gadgetbridge.activities.AbstractSettingsActivityV2;
import nodomain.freeyourgadget.gadgetbridge.util.GB;

public class NostrSyncPreferencesActivity extends AbstractSettingsActivityV2 {
    @Override
    protected PreferenceFragmentCompat newFragment() {
        return new NostrSyncPreferencesFragment();
    }

    public static class NostrSyncPreferencesFragment extends AbstractPreferenceFragment {
        @Override
        public void onCreatePreferences(final Bundle savedInstanceState, final String rootKey) {
            setPreferencesFromResource(R.xml.preferences_nostr, rootKey);

            setInputTypeFor(NostrSyncConfig.PREF_RELAY, InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI);
            setInputTypeFor(NostrSyncConfig.PREF_PRIVATE_KEY,
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                            | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
            setInputTypeFor(NostrSyncConfig.PREF_RECIPIENT,
                    InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
            setInputTypeFor(NostrSyncConfig.PREF_KIND, InputType.TYPE_CLASS_NUMBER);
            setInputTypeFor(NostrSyncConfig.PREF_DAYS, InputType.TYPE_CLASS_NUMBER);
            setInputTypeFor(NostrSyncConfig.PREF_INTERVAL_HOURS, InputType.TYPE_CLASS_NUMBER);

            final Preference enabled = findPreference(NostrSyncConfig.PREF_ENABLED);
            if (enabled != null) {
                enabled.setOnPreferenceChangeListener((preference, newValue) -> {
                    NostrSyncScheduler.scheduleAlarm(requireContext().getApplicationContext(),
                            NostrSyncConfig.getIntervalHours(), Boolean.TRUE.equals(newValue));
                    return true;
                });
            }

            final Preference interval = findPreference(NostrSyncConfig.PREF_INTERVAL_HOURS);
            if (interval != null) {
                interval.setOnPreferenceChangeListener((preference, newValue) -> {
                    int hours = NostrSyncConfig.getIntervalHours();
                    try {
                        hours = Integer.parseInt(String.valueOf(newValue).trim());
                    } catch (NumberFormatException ignored) {
                    }
                    NostrSyncScheduler.scheduleAlarm(requireContext().getApplicationContext(),
                            Math.max(1, Math.min(168, hours)), NostrSyncConfig.isEnabled());
                    return true;
                });
            }

            final Preference privateKey = findPreference(NostrSyncConfig.PREF_PRIVATE_KEY);
            if (privateKey != null) {
                privateKey.setOnPreferenceChangeListener((preference, newValue) -> {
                    preference.setSummary(describePrivateKey(String.valueOf(newValue)));
                    return true;
                });
            }

            final Preference recipient = findPreference(NostrSyncConfig.PREF_RECIPIENT);
            if (recipient != null) {
                recipient.setOnPreferenceChangeListener((preference, newValue) -> {
                    preference.setSummary(describeRecipient(String.valueOf(newValue)));
                    return true;
                });
            }

            final Preference copyNpub = findPreference("nostr_sync_copy_npub");
            if (copyNpub != null) {
                copyNpub.setOnPreferenceClickListener(preference -> {
                    copyNpubToClipboard();
                    return true;
                });
            }

            final Preference generateKey = findPreference("nostr_sync_generate_key");
            if (generateKey != null) {
                generateKey.setOnPreferenceClickListener(preference -> {
                    confirmGenerateKey();
                    return true;
                });
            }

            final Preference syncNow = findPreference("nostr_sync_now");
            if (syncNow != null) {
                syncNow.setOnPreferenceClickListener(preference -> {
                    NostrSyncManager.syncAsync(requireContext().getApplicationContext(), true);
                    GB.toast(requireContext(), getString(R.string.nostr_sync_started), Toast.LENGTH_SHORT, GB.INFO);
                    return true;
                });
            }

            final Preference resetState = findPreference("nostr_sync_reset_state");
            if (resetState != null) {
                resetState.setOnPreferenceClickListener(preference -> {
                    NostrSyncConfig.clearPublishedHashes(requireContext().getApplicationContext());
                    updateStatus();
                    GB.toast(requireContext(), getString(R.string.nostr_sync_reset_done), Toast.LENGTH_SHORT, GB.INFO);
                    return true;
                });
            }

            updateSummaries();
        }

        @Override
        public void onResume() {
            super.onResume();
            updateSummaries();
        }

        private void updateSummaries() {
            final Preference privateKey = findPreference(NostrSyncConfig.PREF_PRIVATE_KEY);
            if (privateKey != null) {
                privateKey.setSummary(describePrivateKey(NostrSyncConfig.getPrivateKeyInput()));
            }
            final Preference recipient = findPreference(NostrSyncConfig.PREF_RECIPIENT);
            if (recipient != null) {
                recipient.setSummary(describeRecipient(NostrSyncConfig.getRecipientInput()));
            }
            updateStatus();
        }

        private void updateStatus() {
            final Preference status = findPreference("nostr_sync_status");
            if (status == null) {
                return;
            }
            final long lastSync = NostrSyncConfig.getLastSyncTime(requireContext());
            if (lastSync == 0) {
                status.setSummary(R.string.nostr_sync_status_never);
                return;
            }
            final String when = DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.MEDIUM)
                    .format(new Date(lastSync));
            final String result = getString(NostrSyncConfig.getLastSyncOk(requireContext())
                    ? R.string.nostr_sync_status_ok : R.string.nostr_sync_status_failed);
            status.setSummary(getString(R.string.nostr_sync_status_format, when + " " + result,
                    NostrSyncConfig.getLastSyncMessage(requireContext())));
        }

        private String describePrivateKey(final String input) {
            if (input == null || input.trim().isEmpty()) {
                return getString(R.string.nostr_sync_key_not_set);
            }
            try {
                final byte[] priv = NostrKeys.parsePrivateKey(input);
                final String npub = NostrKeys.npubFromPrivateKey(priv);
                NostrKeys.wipe(priv);
                return truncate(npub);
            } catch (RuntimeException e) {
                return getString(R.string.nostr_sync_key_invalid, e.getMessage());
            }
        }

        private String describeRecipient(final String input) {
            if (input == null || input.trim().isEmpty()) {
                return getString(R.string.nostr_sync_recipient_self);
            }
            try {
                final String trimmed = input.trim();
                if (Nip05Resolver.isNip05Input(trimmed)) {
                    Nip05Resolver.validateIdentifier(trimmed);
                    return truncate(trimmed);
                }
                final byte[] pub = NostrKeys.parsePublicKey(input);
                final String hex = Hex.encode(pub);
                return truncate(hex);
            } catch (RuntimeException e) {
                return getString(R.string.nostr_sync_key_invalid, e.getMessage());
            }
        }

        private String truncate(final String value) {
            if (value.length() <= 24) {
                return value;
            }
            return value.substring(0, 14) + "…" + value.substring(value.length() - 8);
        }

        private void copyNpubToClipboard() {
            try {
                final byte[] priv = NostrKeys.parsePrivateKey(NostrSyncConfig.getPrivateKeyInput());
                final String npub = NostrKeys.npubFromPrivateKey(priv);
                NostrKeys.wipe(priv);
                final ClipboardManager clipboard =
                        (ClipboardManager) requireContext().getSystemService(Context.CLIPBOARD_SERVICE);
                if (clipboard != null) {
                    clipboard.setPrimaryClip(ClipData.newPlainText("npub", npub));
                    GB.toast(requireContext(), getString(R.string.nostr_sync_copied_npub), Toast.LENGTH_SHORT, GB.INFO);
                }
            } catch (RuntimeException e) {
                GB.toast(requireContext(), getString(R.string.nostr_sync_no_key), Toast.LENGTH_SHORT, GB.WARN);
            }
        }

        private void confirmGenerateKey() {
            new MaterialAlertDialogBuilder(requireContext())
                    .setTitle(R.string.nostr_sync_generate_key)
                    .setMessage(R.string.nostr_sync_generate_key_confirm)
                    .setPositiveButton(android.R.string.ok, (dialog, which) -> generateKey())
                    .setNegativeButton(android.R.string.cancel, null)
                    .show();
        }

        private void generateKey() {
            final byte[] priv = NostrKeys.generatePrivateKey();
            final String nsec = NostrKeys.nsecFromPrivateKey(priv);
            final String npub = NostrKeys.npubFromPrivateKey(priv);
            NostrKeys.wipe(priv);
            NostrSyncConfig.setPrivateKeyInput(nsec);
            updateSummaries();
            new MaterialAlertDialogBuilder(requireContext())
                    .setTitle(R.string.nostr_sync_generated_title)
                    .setMessage(getString(R.string.nostr_sync_generated_message, npub, nsec))
                    .setPositiveButton(android.R.string.ok, null)
                    .show();
        }
    }
}
