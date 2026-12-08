<?php
function store($request, $user) {
    $user->fill($request->all()); // expect-finding: php.mass-assignment covers: Laravel Eloquent
    return User::create($_POST); // expect-finding: php.mass-assignment
}
// Hardened: only validated fields.
function storeSafe($request) {
    return User::create($request->only(['name', 'email']));
}
// Phase 3: a model that turns mass-assignment protection off entirely.
class Order extends Model
{
    protected $guarded = []; // expect-finding: php.mass-assignment covers: Eloquent $guarded = []
}
// Hardened: a real deny-list / allow-list.
class Invoice extends Model
{
    protected $guarded = ['id', 'is_paid'];
}
class Coupon extends Model
{
    protected $fillable = ['code'];
}
