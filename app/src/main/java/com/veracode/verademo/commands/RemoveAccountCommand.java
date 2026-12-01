package com.veracode.verademo.commands;

import java.io.UnsupportedEncodingException;
import java.net.URLEncoder;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Objects;

import org.apache.log4j.LogManager;
import org.apache.log4j.Logger;

public class RemoveAccountCommand implements BlabberCommand {
	private static final Logger logger = LogManager.getLogger("VeraDemo:RemoveAccountCommand");

	private Connection connect;

	public RemoveAccountCommand(Connection connect, String username) {
		super();
		this.connect = connect;
	}

	/*
	 * (non-Javadoc)
	 * 
	 * @see com.veracode.verademo.commands.Command#execute()
	 */
	@Override
	public void execute(String blabberUsername) {
		String sqlQuery = "DELETE FROM listeners WHERE blabber=? OR listener=?;";
		logger.info(sqlQuery);
		PreparedStatement action;
		try {
			action = connect.prepareStatement(sqlQuery);

			action.setString(1, blabberUsername);
			action.setString(2, blabberUsername);
			action.execute();

			/* START FIXED VULNERABILITY */
			// Use try-with-resources to ensure Statement and ResultSet are properly closed (CWE-404)
			// Use PreparedStatement with parameterized queries to prevent SQL injection (CWE-89)
			// Use URLEncoder.encode for log messages to prevent log injection (CWE-117)
			sqlQuery = "SELECT blab_name FROM users WHERE username = ?";
			try {
				logger.info("Query: SELECT blab_name FROM users WHERE username = " + URLEncoder.encode(Objects.toString(blabberUsername, ""), "UTF-8"));
			} catch (UnsupportedEncodingException e) {
				logger.info("Query: SELECT blab_name FROM users WHERE username = [encoded]");
			}

			try (PreparedStatement selectStmt = connect.prepareStatement(sqlQuery)) {
				selectStmt.setString(1, blabberUsername);
				try (ResultSet result = selectStmt.executeQuery()) {
					result.next();
					String blabName = result.getString(1);

					String event = "Removed account for blabber " + blabName;
					sqlQuery = "INSERT INTO users_history (blabber, event) VALUES (?, ?)";
					try {
						logger.info("Query: INSERT INTO users_history for blabber " + URLEncoder.encode(Objects.toString(blabberUsername, ""), "UTF-8"));
					} catch (UnsupportedEncodingException e) {
						logger.info("Query: INSERT INTO users_history for blabber [encoded]");
					}

					try (PreparedStatement insertStmt = connect.prepareStatement(sqlQuery)) {
						insertStmt.setString(1, blabberUsername);
						insertStmt.setString(2, event);
						insertStmt.execute();
					}

					sqlQuery = "DELETE FROM users WHERE username = ?";
					try {
						logger.info("Query: DELETE FROM users WHERE username = " + URLEncoder.encode(Objects.toString(blabberUsername, ""), "UTF-8"));
					} catch (UnsupportedEncodingException e) {
						logger.info("Query: DELETE FROM users WHERE username = [encoded]");
					}

					try (PreparedStatement deleteStmt = connect.prepareStatement(sqlQuery)) {
						deleteStmt.setString(1, blabberUsername);
						deleteStmt.execute();
					}
				}
			}
			/* END FIXED VULNERABILITY */

		} catch (SQLException e) {
			e.printStackTrace();
		}
	}
}
