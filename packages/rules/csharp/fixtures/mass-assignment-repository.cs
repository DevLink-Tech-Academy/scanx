using Microsoft.EntityFrameworkCore;

namespace Fixtures
{
    // Fix pass: the EF Core repository update idiom copies a service-layer entity, not
    // request data; SetValues is mass assignment only in a controller / page model.
    public class ProductRepository
    {
        private readonly AppDbContext _context;
        public void Update(Product product)
        {
            var existing = _context.Products.Find(product.Id);
            _context.Entry(existing).CurrentValues.SetValues(product);
            _context.SaveChanges();
        }
    }
}
