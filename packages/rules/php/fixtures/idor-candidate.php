<?php
// scanx-fixture-ignore: *.entity-exposure, *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.user-enumeration (adjudicates only its own route rule)
Route::get('/invoices/{id}', function ($id) { // expect-finding: php.idor-candidate covers: Laravel Eloquent
    return Invoice::findOrFail($id);
})->middleware('auth');
Route::get('/mine/{id}', function ($id) {
    return Invoice::where('user_id', Auth::id())->findOrFail($id);
})->middleware('auth');
// Not IDOR: a constant id; a policy check.
Route::get('/settings', function () {
    return Setting::find(1);
})->middleware('auth');
Route::get('/policy/{id}', function ($id) {
    $invoice = Invoice::findOrFail($id);
    Gate::authorize('view', $invoice);
    return $invoice;
})->middleware('auth');
// Plan 12 Task 8: write-by-id.
Route::delete('/invoices/{id}', function ($id) { // expect-finding: php.idor-candidate
    Invoice::destroy($id);
})->middleware('auth');
Route::delete('/mine/{id}', function ($id) {
    Invoice::where('user_id', Auth::id())->where('id', $id)->delete();
})->middleware('auth');
// Depth phase 5: Doctrine repository / EntityManager lookups by a client-supplied id.
class InvoiceController extends AbstractController
{
    #[Route('/invoices/{id}/pdf')] // expect-finding: php.idor-candidate covers: Doctrine repository
    public function pdf(int $id, InvoiceRepository $invoiceRepository): Response
    {
        return $this->json($invoiceRepository->find($id));
    }

    #[Route('/invoices/{id}/raw')] // expect-finding: php.idor-candidate
    public function raw(int $id, EntityManagerInterface $em): Response
    {
        return $this->json($em->find(Invoice::class, $id));
    }

    #[Route('/invoices/{id}/checked')]
    public function checked(int $id, InvoiceRepository $invoiceRepository): Response
    {
        $invoice = $invoiceRepository->find($id);
        $this->denyAccessUnlessGranted('view', $invoice);
        return $this->json($invoice);
    }

    #[Route('/invoices/{id}/cached')]
    public function cached(int $id): Response
    {
        return $this->json($this->cache->find($id));
    }
}
