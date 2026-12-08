<?php
// Plan 12 Task 9: hardened — the password is in $hidden.
class User extends Authenticatable
{
    protected $fillable = ['name', 'email', 'password'];
    protected $hidden = ['password', 'remember_token'];
}
