using JWTAuthTokenNet9.Dto;
using JWTAuthTokenNet9.Entites;

namespace JWTAuthTokenNet9.Services
{
    public interface IAuthService
    {
        Task<User?> RegisterAsync(UserDto requst);
        Task<TokenResponseDto?> LoginAsync(UserDto requst);
        Task<TokenResponseDto?> RefreshTokenAsync(RefreshTokenRequstDto requst);
    }
}
