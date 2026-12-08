// routes/allocations.js — cross-file: source here, sink in the DAO
const { AllocationsDAO } = require("../data/allocations-dao");
function displayAllocations(req, res, db) {
  const dao = new AllocationsDAO(db);
  dao.getByUserIdAndThreshold(req.query.userId, req.query.threshold, (err, docs) => res.render("allocations", { docs }));
}
module.exports = { displayAllocations };
