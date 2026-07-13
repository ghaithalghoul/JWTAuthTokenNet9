using JWTAuthTokenNet9.Data;
using JWTAuthTokenNet9.Dto;
using JWTAuthTokenNet9.Entites;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;

namespace JWTAuthTokenNet9.Services
{
    public class AuthService(AppDbContext context ,IConfiguration configuration) : IAuthService
    {
        public async Task<TokenResponseDto?> LoginAsync(UserDto requst)
        {
            var user = await context.Users.FirstOrDefaultAsync(x => x.UserName == requst.UserName);
            if (user is null) return null;
            if (new PasswordHasher<User>().VerifyHashedPassword(user, user.PasswordHash, requst.PasswordHash)
                == PasswordVerificationResult.Failed) return null;
            return  await CreateTokenResponse(user);
            
        }

        private async Task<TokenResponseDto> CreateTokenResponse(User user)
        {
            return new TokenResponseDto
            {
                AccessToken = CreateToken(user),
                RefreshToken = await GenarateAndSaveRefreshTokenAsync(user),
            };
        }

        public async Task<User?> RegisterAsync(UserDto requst)
        {
            if (await context.Users.AnyAsync(x => x.UserName == requst.UserName)) return null;
            var user = new User();
            var hashedpassword = new PasswordHasher<User>().HashPassword(user, requst.PasswordHash);
            user.UserName = requst.UserName;
            user.PasswordHash = hashedpassword;
            context.Users.Add(user);
            await context.SaveChangesAsync();
            return user;
        }
        public async Task<TokenResponseDto?> RefreshTokenAsync(RefreshTokenRequstDto requst)
        {
            var user = await ValidateRefreshToken(requst.UserId, requst.RefreshToken);
            if (user is null) return null;
            return await CreateTokenResponse(user);
        }
        private async Task<User?> ValidateRefreshToken(Guid UserId,string Refreshtoken)
        {
            var user = await context.Users.FindAsync(UserId);
            if(user is null || user.RefreshToken != Refreshtoken ||
                user.RefreshTokenExpiryTime <= DateTime.UtcNow) return null;
            return user;

        }
        private string GernarateRefreshToken()
        {
            var randomnuber = new Byte[32];
            using var rng = RandomNumberGenerator.Create();
            rng.GetBytes(randomnuber);
            return Convert.ToBase64String(randomnuber);
        }
        private async Task<string> GenarateAndSaveRefreshTokenAsync(User user)
        {
            var refreshtoken = GernarateRefreshToken();
            user.RefreshToken = refreshtoken;
            user.RefreshTokenExpiryTime = DateTime.UtcNow.AddDays(7);
            await context.SaveChangesAsync();
            return refreshtoken;
        }
        private string CreateToken(User user)
        {
            var claims = new List<Claim>
            {
                new Claim(ClaimTypes.Name , user.UserName),
                new Claim(ClaimTypes.NameIdentifier , user.Id.ToString()),
                new Claim(ClaimTypes.Role,user.Role)
            };
            var key = new SymmetricSecurityKey(
                Encoding.UTF8.GetBytes(configuration.GetValue<string>("AppSettings:Token")!));
            var creds = new SigningCredentials(key, SecurityAlgorithms.HmacSha512);
            var tokenDiscriptor = new JwtSecurityToken(
                issuer: configuration.GetValue<string>("AppSettings:Issuer"),
                audience: configuration.GetValue<string>("AppSettings:Audience"),
                claims: claims,
                expires: DateTime.UtcNow.AddDays(1),
                signingCredentials: creds
                );
            return new JwtSecurityTokenHandler().WriteToken(tokenDiscriptor);
        }
    }
}
