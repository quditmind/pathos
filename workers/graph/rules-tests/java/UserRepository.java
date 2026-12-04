// Test fixture for the Governed Code graph rules (example code, not executed).
package com.example.data;

import org.springframework.data.jpa.repository.JpaRepository;

// ruleid: pathos-graph-java-db-spring-data
public interface UserRepository extends JpaRepository<User, Long> {
}
