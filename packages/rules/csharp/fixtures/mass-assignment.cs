// scanx-fixture-ignore: *.route-missing-authz, *.idor-candidate (the [HttpPut] action is here for mass assignment only)
using System;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace Fixtures
{
    public class MassAssignment
    {
        public async System.Threading.Tasks.Task<bool> Edit(object student)
        {
            return await TryUpdateModelAsync(student); // expect-finding: cs.mass-assignment covers: ASP.NET Core MVC
        }

        public bool EditMvc5(object student)
        {
            return TryUpdateModel(student); // expect-finding: cs.mass-assignment covers: ASP.NET MVC 5
        }

        // Hardened: an include list.
        public async System.Threading.Tasks.Task<bool> EditSafe(object student)
        {
            return await TryUpdateModelAsync(student, "", s => s);
        }

        // Phase 3: EF Core copies every property of the posted entity onto the tracked one.
        [HttpPut("{id}")]
        public void Put(int id, Product product)
        {
            var existing = _db.Products.Find(id);
            _db.Entry(existing).CurrentValues.SetValues(product); // expect-finding: cs.mass-assignment covers: EF Core SetValues
            _db.SaveChanges();
        }

        // Safe: an explicit DTO (only its properties are copied), and concurrency resolution
        // from the database's own values.
        public void PutDto(int id, ProductDto dto, ProductInput input)
        {
            var existing = _db.Products.Find(id);
            _db.Entry(existing).CurrentValues.SetValues(dto);
            _db.Entry(existing).CurrentValues.SetValues(input);
            var entry = _db.Entry(existing);
            var databaseValues = entry.GetDatabaseValues();
            entry.OriginalValues.SetValues(databaseValues);
            entry.CurrentValues.SetValues(databaseValues);
            cache.SetValues(product);
        }

        System.Threading.Tasks.Task<bool> TryUpdateModelAsync(object m, string p = "", Func<object, object> f = null) { return null; }
    }
}
