# yii2-crypto-address-validator

Zero-dependency Yii2 attribute validator and deterministic PHP 7.4+ helper for verifying cryptocurrency address checksums, custodial Destination Tags / Memos, and lookalike address-poisoning patterns across 12 core blockchain families (`EVM`, `BTC`, `SOL`, `XRP`, `XLM`, `ATOM`, `TON`, `TRX`, `SUI`, `APT`, `HBAR`, `EOS`).

Interactive online tool & specs: [AllSwap Multi-Chain Address & Memo Validator](https://allswap.io/tools/address-validator) · Cross-chain safety guides: [AllSwap Learning Center](https://allswap.io/learn) · API docs: [AllSwap Developer Docs](https://allswap.io/docs).

## Installation

Install via Composer:

```bash
composer require allswap/yii2-crypto-address-validator
```

## Usage in a Yii2 Model

```php
use allswap\yii2\address\CryptoAddressValidator;

class PayoutForm extends \yii\base\Model
{
    public string $network = 'XRP';
    public string $wallet_address = '';
    public string $destination_tag = '';
    public string $trusted_address = '';

    public function rules(): array
    {
        return [
            [['network', 'wallet_address'], 'required'],
            [
                ['wallet_address'],
                CryptoAddressValidator::class,
                'chainAttribute' => 'network',
                'memoAttribute' => 'destination_tag',
                'trustedAttribute' => 'trusted_address',
            ],
        ];
    }
}
```

## Direct Static Validation

```php
use allswap\yii2\address\AddressValidator;

$result = AddressValidator::validate('BTC', 'bc1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3h8ffkz');
// ['valid' => true, 'code' => 'VALID_VERIFIED', 'chain' => 'BTC', ...]
```

## Running Tests

```bash
php tests/run_tests.php
```
