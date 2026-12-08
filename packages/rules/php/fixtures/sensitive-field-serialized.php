<?php
// Plan 12 Task 9: a model with a password attribute it does not hide.
class Account extends Model
{
    protected $fillable = ['name', 'email', 'password']; // expect-finding: php.sensitive-field-serialized covers: Laravel Eloquent
}
