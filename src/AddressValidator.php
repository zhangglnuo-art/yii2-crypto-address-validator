<?php

declare(strict_types=1);

namespace allswap\yii2\address;

/**
 * Deterministic multi-chain cryptocurrency address, checksum, memo tag,
 * and lookalike address-poisoning validator across 12 core blockchain families.
 */
final class AddressValidator
{
    public const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
    public const XRP_ALPHABET    = 'rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz';
    public const BECH32_CHARSET  = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
    public const BASE32_STD      = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    /**
     * @return array<string, array{name:string, pattern:string, requiresMemo:bool, memoName:string, memoPattern:?string}>
     */
    public static function chainRules(): array
    {
        return [
            'EVM'  => [
                'name' => 'Ethereum / Arbitrum / Base / Optimism / Polygon / BNB (EVM)',
                'pattern' => '/^0x[a-fA-F0-9]{40}$/',
                'requiresMemo' => false,
                'memoName' => 'None',
                'memoPattern' => null,
            ],
            'BTC'  => [
                'name' => 'Bitcoin (Legacy Base58Check / SegWit Bech32 / Taproot Bech32m)',
                'pattern' => '/^(1[a-km-zA-HJ-NP-Z1-9]{25,34}|3[a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{25,87})$/',
                'requiresMemo' => false,
                'memoName' => 'None',
                'memoPattern' => null,
            ],
            'SOL'  => [
                'name' => 'Solana (Ed25519 Base58)',
                'pattern' => '/^[1-9A-HJ-NP-Za-km-z]{32,44}$/',
                'requiresMemo' => false,
                'memoName' => 'SPL Memo (Optional)',
                'memoPattern' => null,
            ],
            'XRP'  => [
                'name' => 'XRP Ledger (XRPL Base58Check)',
                'pattern' => '/^r[rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz]{24,34}$/',
                'requiresMemo' => true,
                'memoName' => 'Destination Tag (32-bit uint)',
                'memoPattern' => '/^[0-9]{1,10}$/',
            ],
            'XLM'  => [
                'name' => 'Stellar Lumens (StrKey CRC16-XModem)',
                'pattern' => '/^G[A-Z2-7]{55}$/',
                'requiresMemo' => true,
                'memoName' => 'Stellar Memo (up to 28 bytes)',
                'memoPattern' => '/^.{1,28}$/s',
            ],
            'ATOM' => [
                'name' => 'Cosmos Hub (Bech32)',
                'pattern' => '/^cosmos1[qpzry9x8gf2tvdw0s3jn54khce6mua7l]{38}$/',
                'requiresMemo' => true,
                'memoName' => 'Cosmos Memo',
                'memoPattern' => '/^.{1,256}$/s',
            ],
            'TON'  => [
                'name' => 'The Open Network (TON CRC16-XModem / Raw)',
                'pattern' => '/^((EQ|UQ)[A-Za-z0-9_-]{46}|(0|-1):[a-fA-F0-9]{64})$/',
                'requiresMemo' => true,
                'memoName' => 'TON Comment / Memo Tag',
                'memoPattern' => '/^.{1,120}$/s',
            ],
            'TRX'  => [
                'name' => 'TRON (TVM Base58Check)',
                'pattern' => '/^T[1-9A-HJ-NP-Za-km-z]{33}$/',
                'requiresMemo' => false,
                'memoName' => 'None',
                'memoPattern' => null,
            ],
            'SUI'  => [
                'name' => 'Sui Network',
                'pattern' => '/^0x[a-fA-F0-9]{64}$/',
                'requiresMemo' => false,
                'memoName' => 'None',
                'memoPattern' => null,
            ],
            'APT'  => [
                'name' => 'Aptos Network',
                'pattern' => '/^0x[a-fA-F0-9]{1,64}$/',
                'requiresMemo' => false,
                'memoName' => 'None',
                'memoPattern' => null,
            ],
            'HBAR' => [
                'name' => 'Hedera Hashgraph',
                'pattern' => '/^0\.0\.[1-9][0-9]{0,9}$/',
                'requiresMemo' => true,
                'memoName' => 'Hedera Memo (up to 100 bytes)',
                'memoPattern' => '/^.{1,100}$/s',
            ],
            'EOS'  => [
                'name' => 'EOSIO / Vaulta',
                'pattern' => '/^[a-z1-5.]{1,12}$/',
                'requiresMemo' => true,
                'memoName' => 'EOS Memo',
                'memoPattern' => '/^.{1,256}$/s',
            ],
        ];
    }

    public static function verifyBase58Check(string $address, string $alphabet = self::BASE58_ALPHABET): bool
    {
        $bytes = [0];
        $len = strlen($address);
        for ($i = 0; $i < $len; $i++) {
            $pos = strpos($alphabet, $address[$i]);
            if ($pos === false) {
                return false;
            }
            $carry = $pos;
            $bCount = count($bytes);
            for ($j = 0; $j < $bCount; $j++) {
                $carry += $bytes[$j] * 58;
                $bytes[$j] = $carry & 0xff;
                $carry >>= 8;
            }
            while ($carry > 0) {
                $bytes[] = $carry & 0xff;
                $carry >>= 8;
            }
        }
        $zeroChar = $alphabet[0];
        for ($i = 0; $i < $len && $address[$i] === $zeroChar; $i++) {
            $bytes[] = 0;
        }
        $decoded = array_reverse($bytes);
        $dLen = count($decoded);
        if ($dLen < 5) {
            return false;
        }
        $payloadBytes = array_slice($decoded, 0, $dLen - 4);
        $payload = pack('C*', ...$payloadBytes);
        $hash = hash('sha256', hash('sha256', $payload, true), true);
        for ($k = 0; $k < 4; $k++) {
            if ($decoded[$dLen - 4 + $k] !== ord($hash[$k])) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param int[] $values
     */
    private static function bech32Polymod(array $values): int
    {
        $gen = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
        $chk = 1;
        foreach ($values as $v) {
            $b = $chk >> 25;
            $chk = (($chk & 0x1ffffff) << 5) ^ $v;
            for ($i = 0; $i < 5; $i++) {
                if (($b >> $i) & 1) {
                    $chk ^= $gen[$i];
                }
            }
        }
        return $chk;
    }

    public static function verifyBech32(string $address, string $expectedHrp = '', bool $hasWitnessVer = true): bool
    {
        $lower = strtolower($address);
        $upper = strtoupper($address);
        if ($address !== $lower && $address !== $upper) {
            return false;
        }
        $pos = strrpos($lower, '1');
        $len = strlen($lower);
        if ($pos === false || $pos < 1 || $pos + 7 > $len || $len > 90) {
            return false;
        }
        $hrp = substr($lower, 0, $pos);
        if ($expectedHrp !== '' && $hrp !== $expectedHrp) {
            return false;
        }
        $values = [];
        $hrpLen = strlen($hrp);
        for ($i = 0; $i < $hrpLen; $i++) {
            $values[] = ord($hrp[$i]) >> 5;
        }
        $values[] = 0;
        for ($i = 0; $i < $hrpLen; $i++) {
            $values[] = ord($hrp[$i]) & 31;
        }
        $data = [];
        for ($i = $pos + 1; $i < $len; $i++) {
            $idx = strpos(self::BECH32_CHARSET, $lower[$i]);
            if ($idx === false) {
                return false;
            }
            $data[] = $idx;
            $values[] = $idx;
        }
        $polymod = self::bech32Polymod($values);
        if (!$hasWitnessVer) {
            return $polymod === 1;
        }
        $witnessVer = $data[0];
        if ($witnessVer === 0) {
            return $polymod === 1;
        }
        if ($witnessVer >= 1 && $witnessVer <= 16) {
            return $polymod === 0x2bc830a3;
        }
        return false;
    }

    public static function crc16XModem(string $raw): int
    {
        $crc = 0x0000;
        $len = strlen($raw);
        for ($j = 0; $j < $len; $j++) {
            $crc ^= ord($raw[$j]) << 8;
            for ($i = 0; $i < 8; $i++) {
                $crc = ($crc & 0x8000) ? ((($crc << 1) ^ 0x1021) & 0xffff) : (($crc << 1) & 0xffff);
            }
        }
        return $crc;
    }

    public static function verifyStellarStrKey(string $address): bool
    {
        if (strlen($address) !== 56 || $address[0] !== 'G') {
            return false;
        }
        $raw = '';
        $bits = 0;
        $val = 0;
        for ($i = 0; $i < 56; $i++) {
            $idx = strpos(self::BASE32_STD, $address[$i]);
            if ($idx === false) {
                return false;
            }
            $val = ($val << 5) | $idx;
            $bits += 5;
            if ($bits >= 8) {
                $raw .= chr(($val >> ($bits - 8)) & 0xff);
                $bits -= 8;
            }
        }
        if (strlen($raw) !== 35) {
            return false;
        }
        $expected = ord($raw[33]) | (ord($raw[34]) << 8);
        return self::crc16XModem(substr($raw, 0, 33)) === $expected;
    }

    public static function verifyTonFriendly(string $address): bool
    {
        if (strlen($address) !== 48) {
            return false;
        }
        $b64 = strtr($address, '-_', '+/');
        $raw = base64_decode($b64, true);
        if ($raw === false || strlen($raw) !== 36) {
            return false;
        }
        $expected = (ord($raw[34]) << 8) | ord($raw[35]);
        return self::crc16XModem(substr($raw, 0, 34)) === $expected;
    }

    public static function detectAddressPoisoning(string $candidate, string $trusted): bool
    {
        $a = strtolower(trim($candidate));
        $b = strtolower(trim($trusted));
        if ($a === '' || $b === '' || $a === $b) {
            return false;
        }
        $lenA = strlen($a);
        $lenB = strlen($b);
        if ($lenA >= 12 && $lenB >= 12) {
            return substr($a, 0, 5) === substr($b, 0, 5) && substr($a, -4) === substr($b, -4);
        }
        if ($lenA >= 7 && $lenB >= 7) {
            return substr($a, 0, 4) === substr($b, 0, 4) && substr($a, -2) === substr($b, -2);
        }
        return false;
    }

    /**
     * @return array{valid:bool, code:string, chain:string, message:string}
     */
    public static function validate(
        string $chain,
        string $address,
        string $memo = '',
        string $trustedAddress = ''
    ): array {
        $code = strtoupper(trim($chain));
        $rules = self::chainRules();
        if (!isset($rules[$code])) {
            return [
                'valid' => false,
                'code' => 'UNSUPPORTED_CHAIN',
                'chain' => $code,
                'message' => "Unsupported blockchain ticker: {$code}",
            ];
        }

        $rule = $rules[$code];
        $cleanAddr = trim($address);
        $cleanMemo = trim($memo);

        if ($cleanAddr === '' || preg_match($rule['pattern'], $cleanAddr) !== 1) {
            return [
                'valid' => false,
                'code' => 'INVALID_ADDRESS_SYNTAX',
                'chain' => $code,
                'message' => "Invalid {$rule['name']} wallet address syntax.",
            ];
        }

        if ($code === 'BTC') {
            $ok = ($cleanAddr[0] === '1' || $cleanAddr[0] === '3')
                ? self::verifyBase58Check($cleanAddr, self::BASE58_ALPHABET)
                : self::verifyBech32($cleanAddr, 'bc', true);
            if (!$ok) {
                return [
                    'valid' => false,
                    'code' => 'INVALID_CHECKSUM',
                    'chain' => $code,
                    'message' => 'Bitcoin Base58Check / Bech32(m) checksum failed.',
                ];
            }
        } elseif ($code === 'TRX' && !self::verifyBase58Check($cleanAddr, self::BASE58_ALPHABET)) {
            return [
                'valid' => false,
                'code' => 'INVALID_CHECKSUM',
                'chain' => $code,
                'message' => 'TRON Base58Check checksum failed.',
            ];
        } elseif ($code === 'XRP' && !self::verifyBase58Check($cleanAddr, self::XRP_ALPHABET)) {
            return [
                'valid' => false,
                'code' => 'INVALID_CHECKSUM',
                'chain' => $code,
                'message' => 'XRP Ledger Base58Check checksum failed.',
            ];
        } elseif ($code === 'XLM' && !self::verifyStellarStrKey($cleanAddr)) {
            return [
                'valid' => false,
                'code' => 'INVALID_CHECKSUM',
                'chain' => $code,
                'message' => 'Stellar StrKey CRC16-XModem checksum failed.',
            ];
        } elseif ($code === 'ATOM' && !self::verifyBech32($cleanAddr, 'cosmos', false)) {
            return [
                'valid' => false,
                'code' => 'INVALID_CHECKSUM',
                'chain' => $code,
                'message' => 'Cosmos Bech32 checksum failed.',
            ];
        } elseif ($code === 'TON' && (strpos($cleanAddr, 'EQ') === 0 || strpos($cleanAddr, 'UQ') === 0) && !self::verifyTonFriendly($cleanAddr)) {
            return [
                'valid' => false,
                'code' => 'INVALID_CHECKSUM',
                'chain' => $code,
                'message' => 'TON Base64url CRC16-XModem checksum failed.',
            ];
        }

        if ($rule['requiresMemo']) {
            if ($cleanMemo === '') {
                return [
                    'valid' => false,
                    'code' => 'MISSING_MANDATORY_MEMO',
                    'chain' => $code,
                    'message' => "{$code} custodial transfers require a mandatory {$rule['memoName']}.",
                ];
            }
            if ($rule['memoPattern'] !== null && preg_match($rule['memoPattern'], $cleanMemo) !== 1) {
                return [
                    'valid' => false,
                    'code' => 'INVALID_MEMO_FORMAT',
                    'chain' => $code,
                    'message' => "Invalid {$rule['memoName']} format for {$code}.",
                ];
            }
        }

        $cleanTrusted = trim($trustedAddress);
        if ($cleanTrusted !== '' && self::detectAddressPoisoning($cleanAddr, $cleanTrusted)) {
            return [
                'valid' => false,
                'code' => 'ADDRESS_POISONING_ALERT',
                'chain' => $code,
                'message' => 'Lookalike candidate shares prefix/suffix with trusted address while differing in interior bytes.',
            ];
        }

        return [
            'valid' => true,
            'code' => 'VALID_VERIFIED',
            'chain' => $code,
            'message' => "Verified valid {$rule['name']} address and routing configuration.",
        ];
    }
}
