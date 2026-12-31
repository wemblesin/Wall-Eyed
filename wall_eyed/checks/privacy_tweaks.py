# checks.privacy_tweaks - read-only privacy/telemetry posture (ShutUp10-style).
#
# Declarative catalog: one row per Windows privacy setting, read through winreg.
# This check NEVER writes; it only reports hardened vs not.
from __future__ import annotations

from ..report import Finding

try:
    import winreg
except ImportError:  # non-Windows
    winreg = None

# (id, label, hive, path, value_name, kind, hardened, risk)
CATALOG = (
    ("advertising_id", "advertising ID", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", "dword", (0,), ""),
    ("suggested_content", "suggested content in Settings", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338388Enabled", "dword", (0,), ""),
    ("silent_app_install", "silently install suggested apps", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SilentInstalledAppsEnabled", "dword", (0,), ""),
    ("settings_suggestions", "Settings app suggestions", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SystemPaneSuggestionsEnabled", "dword", (0,), ""),
    ("preinstalled_apps", "pre-installed app suggestions", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "PreInstalledAppsEnabled", "dword", (0,), ""),
    ("oem_preinstalled", "OEM pre-installed apps", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "OemPreInstalledAppsEnabled", "dword", (0,), ""),
    ("suggested_338393", "suggested content 338393", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-338393Enabled", "dword", (0,), ""),
    ("suggested_353694", "suggested content 353694", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-353694Enabled", "dword", (0,), ""),
    ("suggested_353696", "suggested content 353696", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "SubscribedContent-353696Enabled", "dword", (0,), ""),
    ("lock_screen_spotlight", "Windows Spotlight lock screen", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "RotatingLockScreenEnabled", "dword", (0,), "cosmetic: disables Windows Spotlight on the lock screen"),
    ("lock_screen_overlay", "lock screen Spotlight overlay", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager", "RotatingLockScreenOverlayEnabled", "dword", (0,), "cosmetic: disables the Spotlight overlay on the lock screen"),
    ("scoobe", "post-update setup suggestions", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\UserProfileEngagement", "ScoobeSystemSettingEnabled", "dword", (0,), ""),
    ("start_track_docs", "Start menu tracks documents", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackDocs", "dword", (0,), ""),
    ("start_track_progs", "Start menu tracks programs", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", "dword", (0,), ""),
    ("sync_provider_notifications", "OneDrive sync provider notifications", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "ShowSyncProviderNotifications", "dword", (0,), ""),
    ("tailored_experiences", "tailored experiences", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", "dword", (0,), ""),
    ("location_consent", "location permission", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", "Value", "sz", ("deny",), "apps lose location access"),
    ("activity_consent", "activity history", "HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\userNotificationListener", "Value", "sz", ("deny",), "activity history is not collected"),
    ("text_collection", "inking and typing text collection", "HKCU", r"SOFTWARE\Microsoft\InputPersonalization", "RestrictImplicitTextCollection", "dword", (1,), ""),
    ("ink_collection", "inking and typing ink collection", "HKCU", r"SOFTWARE\Microsoft\InputPersonalization", "RestrictImplicitInkCollection", "dword", (1,), ""),
    ("allow_telemetry", "diagnostic data level", "HKLM", r"SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", "dword", (0,), "Home/Pro treat 0 as 1 (Required); 0 is honoured only on Enterprise/Education/Server"),
    ("cloud_consumer", "consumer account state content", "HKLM", r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableConsumerAccountStateContent", "dword", (1,), ""),
    ("cloud_optimized", "cloud optimized content", "HKLM", r"SOFTWARE\Policies\Microsoft\Windows\CloudContent", "DisableCloudOptimizedContent", "dword", (1,), ""),
    ("diagtrack", "Connected User Experiences and Telemetry service", "HKLM", r"SYSTEM\CurrentControlSet\Services\DiagTrack", "Start", "dword", (4,), "stops update-failure telemetry and support diagnostics; a feature update can re-enable it"),
    ("wap_push", "WAP Push Message Routing service", "HKLM", r"SYSTEM\CurrentControlSet\Services\dmwappushservice", "Start", "dword", (4,), ""),
    ("delivery_opt", "Delivery Optimization download mode", "HKLM", r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization", "DODownloadMode", "dword", (0, 1), "0 = HTTP only, 1 = LAN, 100 = bypass DO; other values can impair Delivery Optimization"),
)


def _read(hive, path, name):
    root = winreg.HKEY_CURRENT_USER if hive == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    try:
        with winreg.OpenKey(root, path) as key:
            return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def run(cfg, state, sources) -> list[Finding]:
    if winreg is None:
        return [Finding("privacy_tweaks", "skipped", "winreg unavailable (not Windows)")]

    hardened = 0
    misses = []
    for (ident, label, hive, path, name, kind, good, risk) in CATALOG:
        cur = _read(hive, path, name)
        if cur is None:
            misses.append((label, "not set", risk))
            continue
        val = str(cur).strip().lower() if kind == "sz" else cur
        if val in good:
            hardened += 1
        else:
            misses.append((label, str(cur), risk))

    out = [Finding("privacy_tweaks", "green", str(hardened) + "/" + str(len(CATALOG)) + " privacy settings hardened")]
    for (label, cur, risk) in misses[:15]:
        msg = label + " = " + cur
        if risk:
            msg = msg + " [" + risk + "]"
        out.append(Finding("privacy_tweaks", "amber", msg))
    if len(misses) > 15:
        out.append(Finding("privacy_tweaks", "amber", "and " + str(len(misses) - 15) + " more"))
    return out
