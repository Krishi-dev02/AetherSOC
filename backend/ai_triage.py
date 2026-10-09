import httpx
import json

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "llama3.2:3b"

SYSTEM_PROMPT = """You are an expert SOC analyst. Analyze the security alert and respond ONLY with valid JSON in this exact format:
{
  "severity": "Critical|High|Medium|Low",
  "mitre_technique": "Txxxx - Technique Name",
  "confidence": 0.0 to 1.0,
  "summary": "2-3 sentence plain English explanation of what this alert means and recommended next step"
}
Do not add any other text."""

async def triage_alert(alert_data: dict) -> dict:
    prompt = f"""Alert details:
Signature: {alert_data.get('signature')}
Source IP: {alert_data.get('source_ip')}
Destination IP: {alert_data.get('dest_ip')}
Category: {alert_data.get('category')}
Raw: {alert_data.get('raw')}

Analyze this alert."""

    payload = {
        "model": MODEL,
        "prompt": prompt,
        "system": SYSTEM_PROMPT,
        "stream": False,
        "format": "json"
    }

    async with httpx.AsyncClient(timeout=90.0) as client:
        try:
            r = await client.post(OLLAMA_URL, json=payload)
            r.raise_for_status()
            response = r.json()
            result = json.loads(response.get("response", "{}"))
            return result
        except Exception as e:
            return {
                "severity": "Medium",
                "mitre_technique": "T1071 - Application Layer Protocol",
                "confidence": 0.4,
                "summary": f"AI triage failed: {str(e)}. Manual review required."
            }
