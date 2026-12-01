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

			// Use PreparedStatement with parameterized query to prevent SQL injection
			sqlQuery = "SELECT blab_name FROM users WHERE username = ?";
			// Sanitize for log output to prevent log injection
			String safeUsername = URLEncoder.encode(Objects.toString(blabberUsername, ""), "UTF-8");
			logger.info("SELECT blab_name FROM users WHERE username = " + safeUsername);

			try (PreparedStatement sqlStatement = connect.prepareStatement(sqlQuery)) {
				sqlStatement.setString(1, blabberUsername);
				try (ResultSet result = sqlStatement.executeQuery()) {
					if (result.next()) {
					/* START EXAMPLE VULNERABILITY */
					String blabName = result.getString(1);
					String event = "Removed account for blabber " + blabName;

					// Use PreparedStatement for INSERT to prevent SQL injection
					String insertQuery = "INSERT INTO users_history (blabber, event) VALUES (?, ?)";
					try (PreparedStatement insertStmt = connect.prepareStatement(insertQuery)) {
						insertStmt.setString(1, blabberUsername);
						insertStmt.setString(2, event);
						// Sanitize for log output
						String safeEvent = URLEncoder.encode(Objects.toString(event, ""), "UTF-8");
						logger.info("INSERT INTO users_history (blabber, event) VALUES (" + safeUsername + ", " + safeEvent + ")");
						insertStmt.execute();
					}

					// Use PreparedStatement for DELETE to prevent SQL injection
					String deleteQuery = "DELETE FROM users WHERE username = ?";
					try (PreparedStatement deleteStmt = connect.prepareStatement(deleteQuery)) {
						deleteStmt.setString(1, blabberUsername);
						logger.info("DELETE FROM users WHERE username = " + safeUsername);
						deleteStmt.execute();
					}
						/* END EXAMPLE VULNERABILITY */
					}
				}
			}

		} catch (SQLException e) {
			e.printStackTrace();
		} catch (UnsupportedEncodingException e) {
			e.printStackTrace();
		}
	}
}
