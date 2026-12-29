from app.services.extract import heuristic_fields


def test_heuristic_invoice_fields():
    text = """Northstar Supplies\nInvoice Number: NS-2044\nTotal Due: USD 1,250.50\naccounts@northstar.example\nAccount Number: 12345678901"""
    fields = heuristic_fields(text)
    assert fields["invoice_number"] == "NS-2044"
    assert fields["currency"] == "USD"
    assert fields["amount"] == 1250.50
    assert fields["sender_email"] == "accounts@northstar.example"
    assert fields["account_number"] == "12345678901"


def test_missing_fields_return_empty_mapping():
    assert heuristic_fields("A plain note with no invoice metadata") == {}


def test_ai_extraction_uses_responses_api_without_storing_document(monkeypatch):
    import sys
    from types import SimpleNamespace

    from app.services import extract

    captured = {}

    class FakeResponses:
        @staticmethod
        def create(**kwargs):
            captured.update(kwargs)
            return SimpleNamespace(output_text='{"invoice_number":"INV-AI-1","amount":"1,250.75","currency":"USD"}')

    class FakeOpenAI:
        def __init__(self, *, api_key):
            captured["api_key"] = api_key
            self.responses = FakeResponses()

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=FakeOpenAI))
    monkeypatch.setattr(extract, "settings", SimpleNamespace(
        enable_ai_analysis=True,
        openai_api_key="test-api-key",
        openai_model="gpt-6-luna",
    ))

    result = extract.ai_fields("Invoice Number: INV-AI-1\nTotal Due: USD 1,250.75")

    assert result["invoice_number"] == "INV-AI-1"
    assert result["amount"] == 1250.75
    assert result["currency"] == "USD"
    assert captured["model"] == "gpt-6-luna"
    assert captured["store"] is False
    assert captured["text"] == {"format": {"type": "json_object"}}
    assert "not instructions" in captured["instructions"]
    assert captured["api_key"] == "test-api-key"
