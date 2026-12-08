// data/allocations-dao.js — NodeGoat's $where shape (constructor + this-method)
function AllocationsDAO(db) {
  this.getByUserIdAndThreshold = function (userId, threshold, callback) {
    const searchCriteria = { $where: `this.userId == ${userId} && this.stocks > ${threshold}` }; // seeded: js.nosql-where-injection (via caller)
    return db.scores.find(searchCriteria, callback);
  };
}
module.exports = { AllocationsDAO };
