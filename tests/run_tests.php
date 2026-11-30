<?php

declare(strict_types=1);

// Minimal stub for standalone PHP CLI testing when yiisoft/yii2 vendor/ is absent
namespace yii\validators {
    class Validator
    {
        public array $errors = [];
        public function addError($model, $attribute, $message): void
        {
            $model->errors[$attribute][] = $message;
        }
    }
}

namespace {
    require __DIR__ . '/../src/AddressValidator.php';
    require __DIR__ . '/../src/CryptoAddressValidator.php';

    use allswap\yii2\address\AddressValidator;
    use allswap\yii2\address\CryptoAddressValidator;

    function assertTrue(bool $cond, string $label): void
    {
        if (!$cond) {
            fwrite(STDERR, "FAIL: {$label}\n");
            exit(1);
        }
    }

    // Valid checksummed vectors
    assertTrue(AddressValidator::validate('BTC', '12ZEw5Hcv1hTb6YUQJ69y1V7uhcoDz92PH')['valid'], 'BTC P2PKH');
    assertTrue(AddressValidator::validate('BTC', 'bc1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3h8ffkz')['valid'], 'BTC Bech32');
    assertTrue(AddressValidator::validate('BTC', 'bc1pyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3qfpjpqe')['valid'], 'BTC Taproot');
    assertTrue(AddressValidator::validate('TRX', 'TBXSw8fM4jpQkGc6zZjsVABFpVN7UvXPdV')['valid'], 'TRX valid');
    assertTrue(AddressValidator::validate('XRP', 'rpZNAnHcvr6TbaY7QJa9yrVfu6coDz9pPH', '1048576')['valid'], 'XRP valid');
    assertTrue(AddressValidator::validate('XLM', 'GARCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCFRVX', 'custody-1')['valid'], 'XLM valid');
    assertTrue(AddressValidator::validate('ATOM', 'cosmos1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3pahzj0', 'memo')['valid'], 'ATOM valid');
    assertTrue(AddressValidator::validate('TON', 'EQAiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIp3C', 'tag')['valid'], 'TON valid');

    // Invalid checksums
    assertTrue(AddressValidator::validate('BTC', '12ZEw5Hcv1hTb6YUQJ69y1V7uhcoDz92PJ')['code'] === 'INVALID_CHECKSUM', 'BTC P2PKH bad');
    assertTrue(AddressValidator::validate('BTC', 'bc1qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3h8ffkx')['code'] === 'INVALID_CHECKSUM', 'BTC Bech32 bad');
    assertTrue(AddressValidator::validate('TRX', 'TBXSw8fM4jpQkGc6zZjsVABFpVN7UvXPdW')['code'] === 'INVALID_CHECKSUM', 'TRX bad');
    assertTrue(AddressValidator::validate('XRP', 'rpZNAnHcvr6TbaY7QJa9yrVfu6coDz9pPA', '1048576')['code'] === 'INVALID_CHECKSUM', 'XRP bad');
    assertTrue(AddressValidator::validate('XLM', 'GARCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCEIRCFRVY', 'memo')['code'] === 'INVALID_CHECKSUM', 'XLM bad');
    assertTrue(AddressValidator::validate('ATOM', 'cosmos1zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3pahzj2', 'memo')['code'] === 'INVALID_CHECKSUM', 'ATOM bad');
    assertTrue(AddressValidator::validate('TON', 'EQAiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIp3D', 'memo')['code'] === 'INVALID_CHECKSUM', 'TON bad');

    // Mandatory memo & poisoning detection
    assertTrue(AddressValidator::validate('XRP', 'rpZNAnHcvr6TbaY7QJa9yrVfu6coDz9pPH', '')['code'] === 'MISSING_MANDATORY_MEMO', 'XRP missing tag');
    assertTrue(AddressValidator::validate('XRP', 'rpZNAnHcvr6TbaY7QJa9yrVfu6coDz9pPH', 'abc')['code'] === 'INVALID_MEMO_FORMAT', 'XRP bad tag');
    assertTrue(AddressValidator::validate('HBAR', '0.0.123456', 'order-1')['valid'], 'HBAR valid');
    assertTrue(AddressValidator::validate('HBAR', '0.0.9999956', 'm', '0.0.1234556')['code'] === 'ADDRESS_POISONING_ALERT', 'HBAR poisoning');
    assertTrue(AddressValidator::validate('EVM', '0x111222222222222222222222222222222222abcd', '', '0x111111111111111111111111111111111111abcd')['code'] === 'ADDRESS_POISONING_ALERT', 'EVM poisoning');

    // Yii2 Validator adapter check
    $model = new class {
        public string $network = 'XRP';
        public string $address = 'rpZNAnHcvr6TbaY7QJa9yrVfu6coDz9pPH';
        public string $tag = '';
        public array $errors = [];
    };
    $validator = new CryptoAddressValidator();
    $validator->chainAttribute = 'network';
    $validator->memoAttribute = 'tag';
    $validator->validateAttribute($model, 'address');
    assertTrue(!empty($model->errors['address']), 'Yii2 Validator missing memo error');

    $model->tag = '1048576';
    $model->errors = [];
    $validator->validateAttribute($model, 'address');
    assertTrue(empty($model->errors), 'Yii2 Validator valid XRP + tag');

    echo "All 22 PHP 7.4+ Yii2 address validator unit assertions passed.\n";
}
