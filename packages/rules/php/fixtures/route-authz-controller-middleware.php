<?php
// scanx-fixture-ignore: *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.idor-candidate, *.user-enumeration (adjudicates only the route-authz veto)
// A controller constructor installing auth middleware vetoes the route-authz rules project-wide.
class TransferController extends Controller
{
    public function __construct()
    {
        $this->middleware('auth');
    }
}

Route::post('/transfer', [TransferController::class, 'store']);
Route::get('/admin', [AdminController::class, 'index']);
