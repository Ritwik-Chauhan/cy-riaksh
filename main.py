
import hashlib
import json
import os
import tempfile
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session

from androguard.core.apk import APK
from database import Base, SessionLocal, engine
from models import Analysis


app = FastAPI(
    title="Sentinel APK Security Platform",
    description=(
        "AI-assisted Android application security "
        "and forensic analysis platform"
    ),
    version="1.2.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:5174",
        "http://127.0.0.1:5174",
        "http://localhost:5175",
        "http://127.0.0.1:5175",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

Base.metadata.create_all(bind=engine)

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
    "android.permission.CAMERA": "Can access the camera",
    "android.permission.RECORD_AUDIO": "Can record audio",
    "android.permission.READ_SMS": "Can read SMS messages",
    "android.permission.SEND_SMS": "Can send SMS messages",
    "android.permission.RECEIVE_SMS": "Can receive SMS messages",
    "android.permission.READ_CALL_LOG": "Can read call history",
    "android.permission.READ_CONTACTS": "Can access contacts",
    "android.permission.ACCESS_FINE_LOCATION":
        "Can access precise device location",
    "android.permission.READ_PHONE_STATE":
        "Can access certain phone-state information",
}


def utc_now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def get_analysis_record(analysis_id: str):
    db: Session = SessionLocal()
    try:
        record = (
            db.query(Analysis)
            .filter(Analysis.analysis_id == analysis_id)
            .first()
        )
        if record is None:
            raise HTTPException(
                status_code=404,
                detail="Analysis not found.",
            )
        return {
            "analysis_id": record.analysis_id,
            "filename": record.filename,
            "status": record.status,
            "created_at": record.created_at.isoformat() + "Z",
            "updated_at": record.updated_at.isoformat() + "Z",
            "result": (
                json.loads(record.result_json)
                if record.result_json
                else None
            ),
            "error": record.error_message,
        }
    finally:
        db.close()


def update_analysis(analysis_id, status, result=None, error=None):
    db: Session = SessionLocal()
    try:
        record = (
            db.query(Analysis)
            .filter(Analysis.analysis_id == analysis_id)
            .first()
        )
        if record is not None:
            record.status = status
            record.updated_at = utc_now()
            record.error_message = error
            if result is not None:
                record.result_json = json.dumps(result)
            db.commit()
    finally:
        db.close()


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
    """Permission-based screening score, not malware probability."""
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
            "High indicator = 25 points; Medium indicator = 10 points; "
            "Low indicator = 5 points; maximum = 100."
        ),
        "risk_score_note": (
            "This score summarizes configured permission indicators. "
            "It is not a malware probability or confirmed malware verdict."
        ),
    }


def analyze_apk_file(temp_path, filename, file_size, sha256_hash):
    apk = APK(temp_path)

    if not apk.is_valid_APK():
        raise ValueError("The uploaded file is not a valid APK.")

    permissions = sorted(set(apk.get_permissions() or []))

    findings = inspect_permissions(permissions)

    high_count = sum(item["severity"] == "High" for item in findings)
    medium_count = sum(item["severity"] == "Medium" for item in findings)
    low_count = sum(item["severity"] == "Low" for item in findings)

    risk = calculate_risk_score(findings)

    metadata = {
        "app_name": apk.get_app_name() or "Unknown",
        "package_name": apk.get_package() or "Unknown",
        "version_name": apk.get_androidversion_name() or "Unknown",
        "version_code": apk.get_androidversion_code() or "Unknown",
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


@app.post("/upload-apk")
async def upload_apk(file: UploadFile = File(...)):
    filename = os.path.basename(file.filename or "")

    if not filename.lower().endswith(".apk"):
        await file.close()
        raise HTTPException(
            status_code=400,
            detail="Invalid file type. Please upload an .apk file.",
        )

    analysis_id = str(uuid.uuid4())

    db: Session = SessionLocal()
    try:
        record = Analysis(
            analysis_id=analysis_id,
            filename=filename,
            status="queued",
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        db.add(record)
        db.commit()
    finally:
        db.close()

    temp_path = None

    try:
        update_analysis(analysis_id, "processing")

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

        result = analyze_apk_file(
            temp_path,
            filename,
            file_size,
            digest.hexdigest(),
        )

        result["analysis_id"] = analysis_id
        result["analysis_job_status"] = "completed"

        update_analysis(
            analysis_id,
            "completed",
            result=result,
        )

        return result

    except HTTPException as exc:
        update_analysis(
            analysis_id,
            "failed",
            error=str(exc.detail),
        )
        raise

    except Exception as exc:
        update_analysis(
            analysis_id,
            "failed",
            error="Unable to analyze this APK. Please upload a valid Android APK.",
        )
        raise HTTPException(
            status_code=400,
            detail=(
                "Unable to parse or analyze this APK. "
                "Please upload a valid Android APK file."
            ),
        ) from exc

    finally:
        await file.close()

        if temp_path and os.path.exists(temp_path):
            try:
                os.remove(temp_path)
            except OSError:
                pass


@app.get("/analyses")
def list_analyses():
    """List saved analyses, newest first."""
    db: Session = SessionLocal()
    try:
        records = (
            db.query(Analysis)
            .order_by(Analysis.id.desc())
            .all()
        )
        return {
            "total": len(records),
            "analyses": [
                {
                    "analysis_id": record.analysis_id,
                    "filename": record.filename,
                    "status": record.status,
                    "created_at": record.created_at.isoformat() + "Z",
                    "updated_at": record.updated_at.isoformat() + "Z",
                }
                for record in records
            ],
        }
    finally:
        db.close()


@app.get("/analysis/{analysis_id}")
def get_analysis(analysis_id: str):
    """Get one analysis job and its result using its ID."""
    return get_analysis_record(analysis_id)


@app.get("/analysis/{analysis_id}/status")
def get_analysis_status(analysis_id: str):
    """Get the current status of one analysis job."""
    record = get_analysis_record(analysis_id)
    return {
        "analysis_id": record["analysis_id"],
        "filename": record["filename"],
        "status": record["status"],
        "created_at": record["created_at"],
        "updated_at": record["updated_at"],
        "error": record["error"],
    }
