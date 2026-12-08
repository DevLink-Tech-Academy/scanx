// scanx-fixture-ignore: *.entity-exposure, *.route-missing-authz, *.route-unauthenticated, *.csrf-missing, *.rate-limit-missing, *.session-fixation, *.user-enumeration (adjudicates only its own route rule)
namespace Fixtures
{
    [Authorize]
    public class OrdersController : Controller
    {
        [HttpGet("orders/{id}")] // expect-finding: cs.idor-candidate covers: EF Core DbSet
        public IActionResult Get(int id) { return Ok(_db.Orders.Find(id)); }

        [HttpGet("mine/{id}")]
        public IActionResult Mine(int id)
        {
            var o = _db.Orders.Find(id);
            return o.OwnerId == User.FindFirstValue("sub") ? Ok(o) : Forbid();
        }

        // Not IDOR: a constant id.
        [HttpGet("settings")]
        public IActionResult Settings() { return Ok(_db.Settings.Find(1)); }

        // Plan 12 Task 8: repository lookups and write-by-id.
        [HttpDelete("orders/{id}")] // expect-finding: cs.idor-candidate covers: repository pattern
        public async Task<IActionResult> Delete(int id) { await _orderRepository.DeleteAsync(id); return NoContent(); }

        [HttpDelete("mine/{id}")]
        public async Task<IActionResult> DeleteMine(int id)
        {
            var o = await _orderRepository.GetByIdAsync(id);
            if (o.OwnerId != User.FindFirstValue("sub")) return Forbid();
            await _orderRepository.DeleteAsync(id);
            return NoContent();
        }

        // Phase 5: Dapper lookup by the route id with no owner filter.
        [HttpGet("invoices/{id}")] // expect-finding: cs.idor-candidate covers: Dapper
        public IActionResult Invoice(int id)
        {
            using var conn = new SqlConnection(_cs);
            return Ok(conn.QueryFirstOrDefault<Invoice>("SELECT * FROM Invoices WHERE Id = @id", new { id }));
        }

        [HttpGet("receipts/{id}")] // expect-finding: cs.idor-candidate covers: Dapper
        public async Task<IActionResult> Receipt(int id)
        {
            using var connection = new SqlConnection(_cs);
            return Ok(await connection.QuerySingleOrDefaultAsync<Receipt>("SELECT * FROM Receipts WHERE Id = @Id", new { Id = id }));
        }

        // Hardened: the owner is part of the WHERE clause.
        [HttpGet("mine/invoices/{id}")]
        public IActionResult MyInvoice(int id)
        {
            using var conn = new SqlConnection(_cs);
            return Ok(conn.QueryFirstOrDefault<Invoice>("SELECT * FROM Invoices WHERE Id = @id AND OwnerId = @owner", new { id, owner = _me }));
        }

        // Not IDOR: a lookup by a non-id key, and an ordinary cache / repository receiver with a Dapper-like method name.
        [HttpGet("invoices/by-number/{number}")]
        public IActionResult ByNumber(string number)
        {
            using var conn = new SqlConnection(_cs);
            var inv = conn.QueryFirstOrDefault<Invoice>("SELECT * FROM Invoices WHERE Number = @number", new { number });
            var cached = _cache.QueryFirstOrDefault<Invoice>("invoice", new { number });
            return Ok(inv ?? cached);
        }

        // Not reported: the handler makes an explicit permission decision the rule cannot evaluate.
        [HttpDelete("departments/{id}")]
        public async Task<IActionResult> DeleteDepartment(int id)
        {
            if (!this.CheckPermission("orders.delete")) return StatusCode(403);
            await _departmentRepository.DeleteAsync(id);
            return NoContent();
        }
    }
}
