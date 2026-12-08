// Data/IUserDao.cs — interface declaration only (no body): a bodyless,
// flow-less method_declaration that still enters the linker's unique-name
// index (Data/UserDao.cs's FindById and Data/UserDaoAlt.cs's FindById both
// implement it). This is what makes the FindById candidate set 3-wide
// (1 flow-less declaration + 2 flow-bearing implementations) rather than 2 —
// the real WebGoat.NET shape: an interface-typed call whose name resolves to
// several implementations, mirrors packages/rules-engine/test/linker.test.ts's
// "counts only flow-bearing candidates against the cap" coverage.
namespace VulnApp.Data
{
    public interface IUserDao
    {
        void FindById(string id);
    }
}
