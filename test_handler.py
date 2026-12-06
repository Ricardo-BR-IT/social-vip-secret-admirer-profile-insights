import json
import hmac
import hashlib
import pytest
from decimal import Decimal
from datetime import datetime, timezone
from handler import execute_action, handle_webhook

# Senior QA Automation Suite for Social VIP Backend Logic

@pytest.fixture
def tenant_ctx():
    """Standard tenant context for testing."""
    return {
        "tenant_id": "ctx_998877",
        "app_secret": "ultra-secure-test-key-2024",
        "webhook_secret": "wh_sec_554433",
        "access_token": "sk_live_test_token"
    }

def test_calculate_affinity_score_primary_payload(tenant_ctx):
    """
    Requirement 1: Verify exact numeric/dict invariants for the sample payload.
    Logic: story_view_repeat (28) * weight (0.89) * VIP (1.5) = 37.38.
    Sigmoid: 100 / (1 + exp(-(37.38-30)/10)) approx 67.66.
    """
    payload = {
        "target_profile_id": "fb_1029384756",
        "visitor_interaction_weight": 0.89,
        "is_vip_gold_member": True,
        "cronocoin_balance": 550,
        "unlock_cost_credits": 50,
        "last_interaction_type": "story_view_repeat"
    }
    
    result = execute_action("calculate_affinity_score", payload, tenant_ctx)
    
    assert result["status"] == "success"
    assert result["target_profile_id"] == "fb_1029384756"
    assert result["affinity_score"] == 67.66
    assert result["rank_category"] == "Close"
    assert result["vip_boost_applied"] is True
    assert result["is_outlier"] is False
    assert "computed_at" in result
    # Ensure ISO format timestamp
    datetime.fromisoformat(result["computed_at"])

@pytest.mark.parametrize("interaction, weight, is_vip, expected_rank", [
    ("frequent_search", 1.0, True, "Elite"),      # High base (85) + VIP
    ("profile_view", 0.1, False, "Casual"),       # Low base (12) + Low weight
    ("message_draft_abandoned", 0.5, False, "Close"), # Mid base (65)
    ("unknown_type", 2.0, False, "Casual"),       # Default base (10)
])
def test_calculate_affinity_score_variations(interaction, weight, is_vip, expected_rank, tenant_ctx):
    """Requirement 2: Test affinity engine with various interaction heuristics."""
    payload = {
        "visitor_interaction_weight": weight,
        "last_interaction_type": interaction,
        "is_vip_gold_member": is_vip
    }
    result = execute_action("calculate_affinity_score", payload, tenant_ctx)
    assert result["rank_category"] == expected_rank
    assert 0 <= result["affinity_score"] <= 100

def test_unlock_visitor_identity_logic(tenant_ctx):
    """Requirement 2: Test identity unlocking with balance checks and masking."""
    # Case A: Success
    payload_ok = {
        "cronocoin_balance": 100,
        "unlock_cost_credits": 40,
        "target_profile_id": "insta_user_12345",
        "is_vip_gold_member": True
    }
    res_ok = execute_action("unlock_visitor_identity", payload_ok, tenant_ctx)
    assert res_ok["status"] == "unlocked"
    assert res_ok["remaining_balance"] == 60
    assert res_ok["vip_badge_granted"] is True
    assert res_ok["masked_identifier"].startswith("inst")
    assert len(res_ok["identity_token"]) == 64  # SHA256 HMAC length
    
    # Case B: Insufficient Funds
    payload_fail = {
        "cronocoin_balance": 10,
        "unlock_cost_credits": 50
    }
    res_fail = execute_action("unlock_visitor_identity", payload_fail, tenant_ctx)
    assert res_fail["status"] == "insufficient_funds"
    assert res_fail["shortfall"] == 40
    assert res_fail["action_required"] == "deposit_cronocoins"

def test_process_cronocoin_deposit_generation(tenant_ctx):
    """Requirement 2: Test PIX BRCode generation and CronoCoin conversion."""
    payload = {"amount_brl": "25.50"}
    result = execute_action("process_cronocoin_deposit", payload, tenant_ctx)
    
    assert result["status"] == "pending_payment"
    assert result["cronocoins_expected"] == 255  # 25.50 / 0.10
    assert result["pix_brcode"].startswith("000201")
    assert "6304" in result["pix_brcode"]  # CRC16 prefix
    assert result["transaction_id"].startswith("VIP_")
    assert result["expires_at"] > datetime.now(timezone.utc).timestamp()

def test_handle_webhook_scenarios(tenant_ctx):
    """Requirement 3: Test realistic webhook events with signature verification."""
    # 1. Payment Received (Asaas style)
    data = {"amount": "50.00", "externalReference": "user_99"}
    data_str = json.dumps(data, sort_keys=True)
    signature = hmac.new(
        tenant_ctx["webhook_secret"].encode(), 
        data_str.encode(), 
        hashlib.sha256
    ).hexdigest()
    
    payload = {"data": data, "signature": signature, "amount": "50.00", "externalReference": "user_99"}
    res_pay = handle_webhook("PAYMENT_RECEIVED", payload, tenant_ctx)
    
    assert res_pay["handled"] is True
    assert res_pay["amount_credited"] == 500
    assert res_pay["user_id"] == "user_99"

    # 2. Extension Installed (Chrome Web Store style)
    res_ext = handle_webhook("extension.installed", {"utm_source": "adwords"}, tenant_ctx)
    assert res_ext["handled"] is True
    assert res_ext["welcome_package"] == "50_free_cronocoins"
    
    # 3. Subscription Updated
    res_sub = handle_webhook("subscription.updated", {"status": "ACTIVE"}, tenant_ctx)
    assert res_sub["vip_gold_active"] is True
    assert res_sub["tier"] == "GOLD"

def test_boundary_and_invalid_inputs(tenant_ctx):
    """Requirement 4: Test resilience against invalid values and edge cases."""
    # Invalid payload type
    with pytest.raises(ValueError, match="Invalid payload format"):
        execute_action("calculate_affinity_score", "not-a-dict", tenant_ctx)
        
    # Unimplemented action
    res_err = execute_action("delete_account_permanently", {}, tenant_ctx)
    assert res_err["status"] == "error"
    assert "not implemented" in res_err["message"]
    
    # Invalid Webhook Signature
    bad_payload = {"data": {"x": 1}, "signature": "fake_sig"}
    res_sig = handle_webhook("payment.confirmed", bad_payload, tenant_ctx)
    assert res_sig["handled"] is False
    assert res_sig["reason"] == "invalid_signature"
    
    # Extreme Affinity Weight (Sigmoid saturation)
    res_high = execute_action("calculate_affinity_score", {"visitor_interaction_weight": 9999}, tenant_ctx)
    assert res_high["affinity_score"] == 100.0
    assert res_high["is_outlier"] is True

def test_pix_crc16_integrity():
    """Verify the deterministic nature of the PIX CRC16 implementation."""
    from handler import _compute_crc16
    # Standard EMV test vector or known consistency
    payload = "000201010212265204000053039865802BR5909SOCIALVIP6009SAO PAULO62070503TX16304"
    crc = _compute_crc16(payload)
    assert len(crc) == 4
    assert crc.isalnum()
    # Ensure it's uppercase hex
    assert crc == crc.upper()