
import hashlib
import os
import tempfile

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from androguard.core.apk import APK


app = FastAPI(
    title="Sentinel APK Security Platform",
    description=(
        "AI-assisted Android application security "
        "and forensic analysis platform"
    ),
    version="1.1.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

MAX_FILE_SIZE = 200 * 1024 * 1024

HIGH_RISK_PERMISSIONS = {
    "android.permission.REQUEST_INSTALL_PACKAGES":
        "Can request installation of other packages",
    "android.permission.SYSTEM_ALERT_WINDOW":
        "Can draw windows over other applications",
    "android.permission.BIND_ACCESSIBILITY_SERVICE":
        "Associated with accessibility service capabilities",
}

MEDIUM_RISK_PERMISSIONS = {
    "android.permission.CAMERA":
        "Can access the camera",
    "android.permission.RECORD_AUDIO":
        "Can record audio",
    "android.permission.READ_SMS":
        "Can read SMS messages",
    "android.permission.SEND_SMS":
        "Can send SMS messages",
    "android.permission.RECEIVE_SMS":
        "Can receive SMS messages",
    "android.permission.READ_CALL_LOG":
        "Can read call history",
    "android.permission.READ_CONTACTS":
        "Can access contacts",
    "android.permission.ACCESS_FINE_LOCATION":
        "Can access precise device location",
    "android.permission.READ_PHONE_STATE":
        "Can access certain phone-state information",
}


@app.get("/")
def home():
    return {
        "message": "Sentinel APK Security Platform is running!",
        "status": "success",
        "version": app.version,
    }


@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "Sentinel APK Security Platform",
    }


def inspect_permissions(permissions):
    findings = []

    for permission in sorted(set(permissions)):
        if permission in HIGH_RISK_PERMISSIONS:
            findings.append({
                "severity": "High",
                "permission": permission,
                "description": HIGH_RISK_PERMISSIONS[permission],
                "category": "Sensitive permission",
            })

        elif permission in MEDIUM_RISK_PERMISSIONS:
            findings.append({
                "severity": "Medium",
                "permission": permission,
                "description": MEDIUM_RISK_PERMISSIONS[permission],
                "category": "Sensitive permission",
            })

    return findings


def calculate_risk_score(findings):
    """
    Explainable permission-based screening score.
    This is NOT a malware probability.
    """
    points = {
        "High": 25,
        "Medium": 10,
        "Low": 5,
    }

    score = min(
        100,
        sum(points.get(item["severity"], 0) for item in findings),
    )

    if score >= 70:
        level = "Critical"
    elif score >= 40:
        level = "High"
    elif score >= 20:
        level = "Moderate"
    else:
        level = "Low"

    return {
        "risk_score": score,
        "risk_level": level,
        "risk_score_method": (
            "High indicator = 25 points; "
            "Medium indicator = 10 points; "
            "Low indicator = 5 points; maximum = 100."
        ),
        "risk_score_note": (
            "This score summarizes configured permission indicators. "
            "It is not a malware probability or a confirmed malware verdict."
        ),
    }


@app.post("/upload-apk")
async def upload_apk(file: UploadFile = File(...)):
    filename = file.filename or ""

    if not filename.lower().endswith(".apk"):
        raise HTTPException(
            status_code=400,
            detail="Invalid file type. Please upload an .apk file.",
        )

    temp_path = None

    try:
        digest = hashlib.sha256()
        file_size = 0

        with tempfile.NamedTemporaryFile(
            delete=False,
            suffix=".apk",
        ) as temp_file:
            temp_path = temp_file.name

            while True:
                chunk = await file.read(1024 * 1024)

                if not chunk:
                    break

                file_size += len(chunk)

                if file_size > MAX_FILE_SIZE:
                    raise HTTPException(
                        status_code=413,
                        detail="APK exceeds the maximum allowed size of 200 MB.",
                    )

                digest.update(chunk)
                temp_file.write(chunk)

        if file_size == 0:
            raise HTTPException(
                status_code=400,
                detail="The uploaded APK file is empty.",
            )

        sha256_hash = digest.hexdigest()

        try:
            apk = APK(temp_path)

            if not apk.is_valid_APK():
                raise ValueError("The uploaded file is not a valid APK.")

            permissions = sorted(set(apk.get_permissions() or []))

            app_name = apk.get_app_name() or "Unknown"
            package_name = apk.get_package() or "Unknown"
            version_name = apk.get_androidversion_name() or "Unknown"
            version_code = apk.get_androidversion_code() or "Unknown"

        except Exception as exc:
            raise HTTPException(
                status_code=400,
                detail=(
                    "Unable to parse this APK. "
                    "Please upload a valid Android APK file."
                ),
            ) from exc

        findings = inspect_permissions(permissions)

        high_count = sum(
            item["severity"] == "High" for item in findings
        )
        medium_count = sum(
            item["severity"] == "Medium" for item in findings
        )
        low_count = sum(
            item["severity"] == "Low" for item in findings
        )

        risk = calculate_risk_score(findings)

        metadata = {
            "app_name": app_name,
            "package_name": package_name,
            "version_name": version_name,
            "version_code": version_code,
            "file_name": os.path.basename(filename),
            "file_size_bytes": file_size,
            "file_size_kb": round(file_size / 1024, 2),
            "sha256": sha256_hash,
            "permissions": permissions,
            "permission_count": len(permissions),
        }

        return {
            "status": "success",
            "message": "APK uploaded and analyzed successfully.",
            "metadata": metadata,
            "security_findings": findings,
            "finding_count": len(findings),
            "severity_counts": {
                "high": high_count,
                "medium": medium_count,
                "low": low_count,
                "total": len(findings),
            },
            **risk,
            "security_analysis_status": "Permission review completed",
            "analysis_status": "Metadata extracted",
            "malware_verdict": "Not determined",
            "analysis_limitations": [
                "Permission indicators do not confirm malware.",
                "Code-level malware scanning is not integrated.",
                "Runtime behavioral analysis is not integrated.",
                "The risk score is a screening score, not a probability.",
            ],
        }

    except HTTPException:
        raise

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="An unexpected error occurred during APK analysis.",
        ) from exc

    finally:
        await file.close()

        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass
