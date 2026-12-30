const { DataTypes } = require("sequelize");
module.exports = (sequelize) => sequelize.define("Member", {
  email: { type: DataTypes.STRING },
  passportNumber: DataTypes.STRING,
});
