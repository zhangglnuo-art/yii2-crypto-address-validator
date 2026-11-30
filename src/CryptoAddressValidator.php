<?php

declare(strict_types=1);

namespace allswap\yii2\address;

use yii\validators\Validator;

/**
 * Yii2 Model/ActiveRecord attribute validator wrapping AddressValidator.
 *
 * Example model rules():
 * ```php
 * [
 *     ['wallet_address', CryptoAddressValidator::class, 'chainAttribute' => 'network', 'memoAttribute' => 'destination_tag'],
 * ]
 * ```
 */
class CryptoAddressValidator extends Validator
{
    /** @var string Static blockchain ticker (used when chainAttribute is null). */
    public string $chain = 'EVM';

    /** @var string|null Model attribute holding the blockchain ticker (e.g. "network"). */
    public ?string $chainAttribute = null;

    /** @var string|null Model attribute holding the memo / destination tag. */
    public ?string $memoAttribute = null;

    /** @var string|null Model attribute holding an optional trusted reference address. */
    public ?string $trustedAttribute = null;

    /**
     * {@inheritdoc}
     */
    public function validateAttribute($model, $attribute): void
    {
        $address = (string) $model->$attribute;
        $chain = $this->chainAttribute !== null ? (string) $model->{$this->chainAttribute} : $this->chain;
        $memo = $this->memoAttribute !== null ? (string) ($model->{$this->memoAttribute} ?? '') : '';
        $trusted = $this->trustedAttribute !== null ? (string) ($model->{$this->trustedAttribute} ?? '') : '';

        $res = AddressValidator::validate($chain, $address, $memo, $trusted);
        if (!$res['valid']) {
            $this->addError($model, $attribute, $res['message']);
        }
    }

    /**
     * {@inheritdoc}
     */
    protected function validateValue($value): ?array
    {
        $res = AddressValidator::validate($this->chain, (string) $value);
        if (!$res['valid']) {
            return [$res['message'], []];
        }
        return null;
    }
}
