# Testing Scripts

Helper script for testing JMo Security email sending.

## Scripts

### `test_resend_now.sh`

Quick test script for Resend API email sending.

### Usage

```bash
export RESEND_API_KEY="your_key_here"
./scripts/testing/test_resend_now.sh
```

Tests sending email directly through the Resend API.

## Testing Documentation

For complete testing instructions, see:

- [TEST.md](../../TEST.md) - the complete testing guide

## Requirements

- Python with pip (the script installs the `resend` package)
- A Resend API key
