function find(req: any, client: any) {
  client.search("ou=users,dc=x", { filter: "(uid=" + req.query.user + ")" }, () => {}); // expect-finding: js.ldap-injection covers: ldapjs
}
async function findLdapts(req: any, ldapClient: any) {
  return ldapClient.search("ou=users,dc=x", { filter: "(mail=" + req.query.mail + ")" }); // expect-finding: js.ldap-injection covers: ldapts
}
// Hardened: escaped filter value.
function findSafe(req: any, client: any) {
  client.search("ou=users,dc=x", { filter: "(uid=" + escapeLdapFilter(req.query.user) + ")" }, () => {});
}

// Hardened: a search-engine SDK client is not an LDAP client.
function productSearch(req: any, searchClient: any) {
  searchClient.search("products", { q: req.query.q });
}

// Depth parity: activedirectory lookups with a built filter / user name.
function adFind(req: any, ad: any) {
  ad.find("(&(objectClass=user)(cn=" + req.query.name + "))", () => {}); // expect-finding: js.ldap-injection covers: activedirectory
}
function adFindUser(req: any, ad: any) {
  ad.findUser(req.body.username, () => {}); // expect-finding: js.ldap-injection covers: activedirectory
}
// Hardened: escaped value; constant filter.
function adFindSafe(req: any, ad: any) {
  ad.find("(&(objectClass=user)(cn=" + escapeLdapFilter(req.query.name) + "))", () => {});
  ad.findUsers("(objectClass=user)", () => {});
}
