CREATE ROLE role_developer;
CREATE USER dev_user IDENTIFIED BY "<pw>";
GRANT CREATE SESSION TO role_developer;
GRANT EXECUTE ON pkg_shield TO role_developer;
GRANT EXECUTE ON search_requests TO role_developer;
GRANT role_developer TO dev_user;

VARIABLE rc REFCURSOR
EXEC search_requests('PRJ-001', 'requested_name', :rc)
PRINT rc

--in dev_user--
SHOW USER
INSERT INTO daniel_admin.build_project (project_code, project_name, team_label)
VALUES ('PRJ-999', 'x', 'x');