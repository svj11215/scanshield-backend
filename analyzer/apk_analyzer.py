import gc
import zipfile
import logging

# Ensure compatibility with different versions of Androguard
try:
    from androguard.core.apk import APK
except ImportError:
    from androguard.core.bytecodes.apk import APK

# Set up logging
logger = logging.getLogger("androguard.apk")


class LightAPK(APK):
    """
    [OPTIMIZATION] Optimized APK class that subclasses Androguard's APK class.
    It overrides zipfile loading to avoid reading the entire APK archive into memory,
    saving significant RAM (target: <25 MB additional memory during analysis).
    This can be reverted by changing LightAPK back to APK.
    """
    def __init__(self, filename):
        self.filename = filename
        
        # Initialize only the minimum required fields
        self.xml = {}
        self.axml = {}
        self.arsc = {}

        self.package = ""
        self.androidversion = {}
        self.permissions = []
        self.uses_permissions = []
        self.declared_permissions = {}
        self.valid_apk = False

        self._is_signed_v2 = None
        self._is_signed_v3 = None
        self._v2_blocks = []
        self._is_signed_v31 = None
        self._v2_signing_data = None
        self._v3_signing_data = None
        self._v31_signing_data = None

        self._files = {}
        self.files_crc32 = {}

        # [OPTIMIZATION] Open the zip file lazily using python's standard zipfile.ZipFile
        # instead of Androguard's custom ZipEntry.parse (which reads the whole APK to memory).
        self.zip = zipfile.ZipFile(filename, 'r')
        self.__raw = None
        
        # [OPTIMIZATION] Parse only the AndroidManifest.xml (no DEX loading or deep inspection)
        self._apk_analysis()


def analyze_apk(file_path):
    """
    Analyzes the given APK using the lightweight LightAPK subclass.
    """
    apk = None
    try:
        # [OPTIMIZATION] Instantiate the lightweight APK loader
        apk = LightAPK(file_path)
        
        # Extract metadata
        package_name = apk.get_package()
        app_name = apk.get_app_name()
        permissions = list(apk.get_permissions())
        main_activity = apk.get_main_activity()
        min_sdk = apk.get_min_sdk_version()
        target_sdk = apk.get_target_sdk_version()
        
        # [OPTIMIZATION] Free resource parser memory immediately if resources.arsc was loaded
        if hasattr(apk, 'arsc') and apk.arsc:
            apk.arsc.clear()
            
    except Exception as e:
        # [OPTIMIZATION] Graceful fallback to prevent crashes on malformed APKs
        logger.error(f"Error analyzing APK {file_path}: {e}")
        package_name = ""
        app_name = "Unknown (Malformed APK)"
        permissions = []
        main_activity = None
        min_sdk = None
        target_sdk = None
        
    finally:
        # [OPTIMIZATION] Ensure the zip file is closed and garbage collected immediately
        if apk is not None:
            if hasattr(apk, 'zip') and apk.zip:
                try:
                    apk.zip.close()
                except Exception:
                    pass
            del apk
        gc.collect()

    return {
        "package_name": package_name,
        "app_name": app_name,
        "permissions": permissions,
        "main_activity": main_activity,
        "min_sdk": min_sdk,
        "target_sdk": target_sdk,
    }