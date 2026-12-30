@Entity
@Table(name = "patients")
public class Patient {
    @Id private Long id;
    private String firstName;
    private String mobileNumber;
    private String bloodGroup;
    private static final long serialVersionUID = 1L;
}
