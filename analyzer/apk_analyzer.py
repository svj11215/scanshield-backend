from androguard.misc import AnalyzeAPK

def analyze_apk(file_path):
    a, d, dx = AnalyzeAPK(file_path)

    return {
        "package_name": a.get_package(),
        "app_name": a.get_app_name(),
        "permissions": a.get_permissions()
    }