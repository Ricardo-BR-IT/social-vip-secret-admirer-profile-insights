import hashlib
import hmac
import json
import math
import decimal
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional, List
from decimal import Decimal, ROUND_HALF_UP

# Constants for Social VIP Logic
CRONOCOIN_TO_BRL_RATE = Decimal("0.10")  # 1 CronoCoin = R$ 0.10
VIP_GOLD_MULTIPLIER = Decimal("1.50")
PIX_GUI_ID = "00020101021226"  # EMV QRCPS prefix for PIX

def _compute_crc16(data: str) -> str:
    """Computes the CRC16-CCITT (0x1021) checksum for Brazilian PIX BRCode."""
    crc = 0xFFFF
    for char in data:
        crc ^= (ord(char) << 8)
        for _ in range(8):
            if crc & 0x8000:
                crc = (crc << 1) ^ 0x1021
            else:
                crc <<= 1
            crc &= 0xFFFF
    return hex(crc).upper()[2:].zfill(4)

def _generate_pix_payload(tx_id: str, amount: Decimal, merchant: str = "SOCIALVIP") -> str:
    """Generates a deterministic PIX BRCode payload for Asaas/CronoCoin deposits."""
    amt_str = f"{amount:.2f}"
    # Simplified EMV structure: Merchant Account, Category, Currency (BRL=986), Amount, Country, Name, City
    payload = (
        f"{PIX_GUI_ID}52040000530398654{len(amt_str):02}{amt_str}"
        f"5802BR59{len(merchant):02}{merchant}6009SAO PAULO"
        f"62{len(tx_id)+4:02}05{len(tx_id):02}{tx_id}6304"
    )
    return f"{payload}{_compute_crc16(payload)}"

def _calculate_affinity(weight: float, interaction_type: str, is_vip: bool) -> Dict[str, Any]:
    """Heuristic engine to determine 'Secret Admirer' score based on interaction metadata."""
    base_scores = {
        "profile_view": 12,
        "story_view_repeat": 28,
        "photo_zoom": 45,
        "message_draft_abandoned": 65,
        "frequent_search": 85
    }
    base = base_scores.get(interaction_type, 10)
    raw_score = Decimal(str(weight)) * Decimal(base)
    
    if is_vip:
        raw_score *= VIP_GOLD_MULTIPLIER
        
    # Sigmoid normalization to 0-100 range: 100 / (1 + e^(-(x-30)/10))
    try:
        exponent = -float((raw_score - 30) / 10)
        normalized = 100 / (1 + math.exp(exponent))
    except OverflowError:
        normalized = 100.0 if raw_score > 30 else 0.0

    final_score = Decimal(str(normalized)).quantize(Decimal("0.01"), ROUND_HALF_UP)
    
    return {
        "affinity_score": float(final_score),
        "rank_category": "Elite" if final_score > 88 else "Close" if final_score > 55 else "Casual",
        "is_outlier": final_score > 96,
        "vip_boost_applied": is_vip
    }

def execute_action(action: str, payload: Dict[str, Any], tenant_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """
    Core execution router for Social VIP backend logic.
    Supports affinity calculations, identity unlocking, and PIX deposit generation.
    """
    if not isinstance(payload, dict):
        raise ValueError("Invalid payload format: expected dictionary.")

    match action:
        case "calculate_affinity_score":
            weight = payload.get("visitor_interaction_weight", 0.5)
            interaction = payload.get("last_interaction_type", "profile_view")
            is_vip = payload.get("is_vip_gold_member", False)
            
            affinity_data = _calculate_affinity(weight, interaction, is_vip)
            return {
                "status": "success",
                "target_profile_id": payload.get("target_profile_id"),
                "computed_at": datetime.now(timezone.utc).isoformat(),
                **affinity_data
            }

        case "unlock_visitor_identity":
            balance = payload.get("cronocoin_balance", 0)
            cost = payload.get("unlock_cost_credits", 50)
            
            if balance < cost:
                return {
                    "status": "insufficient_funds",
                    "required": cost,
                    "current": balance,
                    "shortfall": cost - balance,
                    "action_required": "deposit_cronocoins"
                }
            
            raw_id = str(payload.get("target_profile_id", "unknown"))
            # Deterministic masking and secure token generation
            masked_id = f"{raw_id[:4]}***{hashlib.sha256(raw_id.encode()).hexdigest()[:6]}"
            secret = tenant_ctx.get("app_secret", "social-vip-default-key").encode()
            identity_token = hmac.new(secret, raw_id.encode(), hashlib.sha256).hexdigest()
            
            return {
                "status": "unlocked",
                "remaining_balance": balance - cost,
                "identity_token": identity_token,
                "masked_identifier": masked_id,
                "vip_badge_granted": payload.get("is_vip_gold_member", False),
                "unlocked_at": datetime.now(timezone.utc).isoformat()
            }

        case "process_cronocoin_deposit":
            amount_brl = Decimal(str(payload.get("amount_brl", "10.00")))
            tx_id = f"VIP_{int(datetime.now(timezone.utc).timestamp())}"
            cronocoins_to_mint = int(amount_brl / CRONOCOIN_TO_BRL_RATE)
            
            pix_code = _generate_pix_payload(tx_id, amount_brl)
            
            return {
                "status": "pending_payment",
                "transaction_id": tx_id,
                "pix_brcode": pix_code,
                "cronocoins_expected": cronocoins_to_mint,
                "expires_at": (datetime.now(timezone.utc).timestamp() + 3600),
                "gateway": "Asaas/SocialVIP"
            }

        case _:
            return {"status": "error", "message": f"Action '{action}' not implemented."}

def handle_webhook(event_type: str, payload: Dict[str, Any], tenant_ctx: Dict[str, Any]) -> Dict[str, Any]:
    """
    Classifies and processes incoming webhooks from Chrome Extension or Payment Gateways.
    """
    webhook_secret = tenant_ctx.get("webhook_secret")
    if webhook_secret and "signature" in payload:
        data_str = json.dumps(payload.get("data", {}), sort_keys=True)
        expected = hmac.new(webhook_secret.encode(), data_str.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, payload["signature"]):
            return {"handled": False, "reason": "invalid_signature"}

    match event_type:
        case "payment.confirmed" | "PAYMENT_RECEIVED":
            val = payload.get("value") or payload.get("amount", "0")
            amount = Decimal(str(val))
            coins = int(amount / CRONOCOIN_TO_BRL_RATE)
            return {
                "handled": True,
                "event": event_type,
                "action": "credit_balance",
                "amount_credited": coins,
                "user_id": payload.get("externalReference") or payload.get("user_id")
            }
            
        case "subscription.updated" | "SUBSCRIPTION_CREATED":
            status = payload.get("status", "").upper()
            is_active = status in ["ACTIVE", "RECEIVED", "CONFIRMED", "TRIALING"]
            return {
                "handled": True,
                "event": event_type,
                "vip_gold_active": is_active,
                "sync_required": True,
                "tier": "GOLD" if is_active else "FREE"
            }

        case "extension.installed":
            return {
                "handled": True,
                "welcome_package": "50_free_cronocoins",
                "onboarding_step": 1,
                "campaign": payload.get("utm_source", "organic")
            }

        case _:
            return {"handled": False, "event_type": event_type, "note": "event_ignored"}

def _sync_to_chrome_cloud(tenant_ctx: Dict[str, Any], data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Prepares structure for external API sync via httpx if token is present."""
    token = tenant_ctx.get("access_token")
    if not token:
        return None
    return {
        "method": "POST",
        "url": "https://api.socialvip.io/v1/extension/sync",
        "headers": {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "X-Tenant-ID": tenant_ctx.get("tenant_id", "default")
        },
        "json": data
    }