namespace JWTAuthTokenNet9.Dto
{
    public class RefreshTokenRequstDto
    {
        public Guid UserId { get; set; }
        public required string RefreshToken { get; set; }
    }
}
